#!/usr/bin/env python
"""
Benchmarks SHRINCS-BIP (https://github.com/SHRINCS/shrincs-bip) on a Jade.

ON THIS BRANCH SHA-256 RUNS ON THE HELD HARDWARE ACCELERATOR
(CONFIG_JADE_PQ_HW_SHA=y). THE TASK THAT STARTS AN OPERATION USES THE
ACCELERATOR; WITH MULTICORE ON, THE SECOND CORE HASHES IN SOFTWARE NEXT TO IT.
SET CONFIG_JADE_PQ_HW_SHA=n TO MEASURE SOFTWARE SHA-256 ONLY.
"""

import argparse
import time

from jadepy.jade import JadeAPI

FXMSS_UNBALANCED = 0
FXMSS_BALANCED = 1

BDS_DEPTH_MIN = 2
BDS_DEPTH_MAX = 31

MESSAGE = bytes(range(32))

UNCACHED_MODES = [
    ('1 core, no cache', dict(use_cache=False, multicore=False)),
    ('2 cores, no cache', dict(use_cache=False, multicore=True)),
]
CACHED_MODES = [
    ('1 core, cache', dict(use_cache=True, multicore=False)),
    ('2 cores, cache', dict(use_cache=True, multicore=True)),
]


def report(label, seconds, size=None, note=''):
    size = f'{size:5d} bytes' if size is not None else ''
    print(f'{label:54s} {seconds * 1000:10.1f} ms   {size} {note}'.rstrip())


def sign_and_verify(jade, **kwargs):
    start = time.perf_counter()
    signature = jade.sign_shrincs_bip(message=MESSAGE, **kwargs)
    seconds = time.perf_counter() - start

    if not jade.verify_shrincs_bip(message=MESSAGE, signature=signature):
        raise AssertionError(f'Jade produced an invalid signature for {kwargs}')
    return seconds, signature


def mean_sign(jade, runs, **kwargs):
    total = 0.0
    signature = None
    for _ in range(runs):
        seconds, signature = sign_and_verify(jade, **kwargs)
        total += seconds
    return total / runs, signature


def bench_keygen(jade, shape, depth):
    for label, multicore in (('1 core', False), ('2 cores', True)):
        start = time.perf_counter()
        pubkey = jade.gen_shrincs_bip_key(bytes=bytes(32), shape=shape, depth=depth, multicore=multicore)
        report(f'keygen, {label}', time.perf_counter() - start, len(pubkey))


def bench_stateful_leaf_cache(jade, last_ctr, runs, runs_uncached):
    for state_ctr in sorted({0, last_ctr // 2, last_ctr}):
        print()
        for label, opts in UNCACHED_MODES:
            seconds, signature = mean_sign(jade, runs_uncached, state_ctr=state_ctr, **opts)
            report(f'stateful sign, counter {state_ctr}, {label}', seconds, len(signature))
        for label, opts in CACHED_MODES:
            seconds, signature = mean_sign(jade, runs, state_ctr=state_ctr, **opts)
            report(f'stateful sign, counter {state_ctr}, {label}', seconds, len(signature))


def bench_stateful_bds(jade, last_ctr, runs, runs_uncached):
    print()
    for state_ctr in sorted({0, last_ctr}):
        for label, opts in UNCACHED_MODES:
            seconds, signature = mean_sign(jade, runs_uncached, state_ctr=state_ctr, **opts)
            report(f'stateful sign, counter {state_ctr}, {label}', seconds, len(signature))

    print()
    next_ctr = 0
    for label, opts in CACHED_MODES:
        first_ctr = next_ctr
        times = []
        signature = None
        while len(times) < runs and next_ctr <= last_ctr:
            seconds, signature = sign_and_verify(jade, state_ctr=next_ctr, **opts)
            times.append(seconds)
            next_ctr += 1

        if not times:
            print(f'(tree used up before the "{label}" run)')
            continue

        report(f'stateful sign, counters {first_ctr}-{next_ctr - 1}, {label}, BDS', sum(times) / len(times),
               len(signature), f'(slowest {max(times) * 1000:.1f} ms)')


def bench_stateful(jade, shape, depth, runs, runs_uncached):
    balanced = shape == FXMSS_BALANCED
    print(f"\nSHRINCS, {'balanced' if balanced else 'unbalanced'} stateful tree of depth {depth} "
          f'(mean of {runs} signatures with the cache, {runs_uncached} without)\n')

    bench_keygen(jade, shape, depth)

    if balanced and BDS_DEPTH_MIN <= depth <= BDS_DEPTH_MAX:
        bench_stateful_bds(jade, (1 << depth) - 1, runs, runs_uncached)
    else:
        last_ctr = (1 << depth) - 1 if balanced else depth
        bench_stateful_leaf_cache(jade, last_ctr, runs, runs_uncached)


def bench_stateless(jade):
    print('\nSHRINCS, stateless signing (one signature each)\n')
    for label, opts in UNCACHED_MODES + CACHED_MODES:
        seconds, signature = sign_and_verify(jade, **opts)
        report(f'stateless sign, {label}', seconds, len(signature))


def depth_in(low, high):
    def parse(text):
        value = int(text)
        if value != 0 and not low <= value <= high:
            raise argparse.ArgumentTypeError(f'must be 0, or between {low} and {high}')
        return value
    return parse


def positive_int(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError('must be at least 1')
    return value


def main():
    parser = argparse.ArgumentParser(description='Benchmark SHRINCS-BIP on a Jade',
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument('--serialport', default=None,
                        help='Serial port or device, eg. /dev/ttyACM0 or tcp:localhost:30121')
    parser.add_argument('--network', default='mainnet', help='Network to unlock the Jade for')
    parser.add_argument('--unbalanced-depth', type=depth_in(1, 255), default=255,
                        help='Depth of the unbalanced stateful tree to benchmark, 0 to skip')
    parser.add_argument('--balanced-depth', type=depth_in(1, BDS_DEPTH_MAX), default=10,
                        help='Depth of the balanced stateful tree to benchmark, 0 to skip')
    parser.add_argument('--runs', type=positive_int, default=20,
                        help='Signatures per measurement when signing with the cache')
    parser.add_argument('--runs-uncached', type=positive_int, default=1,
                        help='Signatures per measurement when signing without the cache, '
                             'which regenerates the tree and so takes seconds')
    parser.add_argument('--skip-stateless', action='store_true', help='Skip the stateless signing benchmark')
    args = parser.parse_args()

    if not args.unbalanced_depth and not args.balanced_depth:
        parser.error('at least one of --unbalanced-depth and --balanced-depth must be set')

    jade = JadeAPI.create_serial(device=args.serialport)
    jade.connect()
    try:
        print('Please unlock your Jade (enter PIN on the device) to continue...')
        jade.auth_user(args.network)

        if args.unbalanced_depth:
            bench_stateful(jade, FXMSS_UNBALANCED, args.unbalanced_depth, args.runs, args.runs_uncached)
        if args.balanced_depth:
            bench_stateful(jade, FXMSS_BALANCED, args.balanced_depth, args.runs, args.runs_uncached)
        if not args.skip_stateless:
            bench_stateless(jade)
    finally:
        jade.disconnect()


if __name__ == '__main__':
    main()
