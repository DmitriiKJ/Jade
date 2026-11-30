#include <stdlib.h>

#include "shr_pool.h"

#ifdef ESP_PLATFORM
#include "sdkconfig.h"

#include "../utils/malloc_ext.h"
#endif

// #define SHRINCS_FORCE_UNICORE 1

#if defined(CONFIG_FREERTOS_NUMBER_OF_CORES) && CONFIG_FREERTOS_NUMBER_OF_CORES > 1                                   \
    && !defined(SHRINCS_FORCE_UNICORE)
#define SHR_MULTICORE 1
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "../jade_tasks.h"

#define SHR_POOL_TASK_STACK 4096
#endif

#define SHR_POOL_PROGRESS_STEPS 20u

static bool shr_multicore_enabled = true;

void shr_set_multicore(const bool enable) { shr_multicore_enabled = enable; }

bool shr_multicore_available(void)
{
#ifdef SHR_MULTICORE
    return true;
#else
    return false;
#endif
}

void* shr_alloc(const size_t size)
{
#ifdef ESP_PLATFORM
    return JADE_MALLOC_DRAM(size);
#else
    void* ptr = malloc(size);
    if (!ptr) {
        abort();
    }
    return ptr;
#endif
}

void shr_free(void* ptr) { free(ptr); }

typedef struct {
    shr_job_fn fn;
    void* arg;
    uint32_t count;
    volatile uint32_t next_pos;
    shrincs_progress_cb cb;
    void* cb_ud;
    uint16_t prog_start;
    uint16_t prog_end;
#ifdef SHR_MULTICORE
    TaskHandle_t primary_handle;
#endif
} shr_pool_t;

static void shr_pool_pull(shr_pool_t* pool, const bool report)
{
    uint32_t pos;
    uint32_t reported = 0;

    while ((pos = __atomic_fetch_add(&pool->next_pos, 1, __ATOMIC_RELAXED)) < pool->count) {
        pool->fn(pool->arg, pos);

        if (report && pool->cb) {
            uint32_t claimed = __atomic_load_n(&pool->next_pos, __ATOMIC_RELAXED);
            if (claimed > pool->count) {
                claimed = pool->count;
            }
            const uint32_t step = claimed * SHR_POOL_PROGRESS_STEPS / pool->count;
            if (step > reported) {
                reported = step;
                pool->cb((uint16_t)(pool->prog_start
                             + (uint32_t)(pool->prog_end - pool->prog_start) * step / SHR_POOL_PROGRESS_STEPS),
                    pool->cb_ud);
            }
        }
    }
}

#ifdef SHR_MULTICORE
static void shr_pool_secondary(void* arg)
{
    shr_pool_t* pool = (shr_pool_t*)arg;
    shr_pool_pull(pool, false);
    xTaskNotifyGive(pool->primary_handle);
    vTaskDelete(NULL);
}
#endif

void shr_parallel_for(const uint32_t count, const shr_job_fn fn, void* arg, const shrincs_progress_cb cb, void* cb_ud,
    const uint16_t prog_start, const uint16_t prog_end)
{
    if (!count) {
        return;
    }

    shr_pool_t pool = {
        .fn = fn,
        .arg = arg,
        .count = count,
        .next_pos = 0,
        .cb = cb,
        .cb_ud = cb_ud,
        .prog_start = prog_start,
        .prog_end = prog_end,
    };

#ifdef SHR_MULTICORE
    BaseType_t task_ret = pdFAIL;
    if (shr_multicore_enabled && count > 1) {
        pool.primary_handle = xTaskGetCurrentTaskHandle();
        task_ret = xTaskCreatePinnedToCore(shr_pool_secondary, "shr_pool", SHR_POOL_TASK_STACK, &pool,
            JADE_TASK_PRIO_TEMPORARY, NULL, JADE_CORE_SECONDARY);
    }

    shr_pool_pull(&pool, true);

    if (task_ret == pdPASS) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    }
#else
    shr_pool_pull(&pool, true);
#endif

    if (cb) {
        cb(prog_end, cb_ud);
    }
}
