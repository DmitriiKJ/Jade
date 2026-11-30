#!/usr/bin/env python
"""Benchmarks the hash-based signature schemes on a Jade: keygen, signing without and with the cache."""

import argparse
import time

from jadepy.jade import JadeAPI

MESSAGE = bytes(range(32))
PATH = [44, 0, 0]


def timed(fn, runs=1):
    start = time.perf_counter()
    for _ in range(runs):
        fn()
    return (time.perf_counter() - start) / runs


def row(scheme, keygen=None, uncached=None, cached=None):
    cells = ' '.join(f'{v * 1000:11.1f}' if v is not None else f"{'-':>11}" for v in (keygen, uncached, cached))
    print(f'{scheme:34s} {cells}', flush=True)


def bench_slh_dsa(jade, is_standard, name, runs):
    row(name,
        timed(lambda: jade.gen_slh_dsa_key(bytes=bytes(32), is_standard=is_standard)),
        timed(lambda: jade.sign_slh_dsa(path=PATH, message=MESSAGE, is_standard=is_standard, use_cache=False)),
        timed(lambda: jade.sign_slh_dsa(path=PATH, message=MESSAGE, is_standard=is_standard), runs))


def bench_shrincs_old(jade, swn, runs):
    row('UXMSS (old SHRINCS)',
        timed(lambda: jade.gen_shrincs_key(bytes=bytes(32))),
        timed(lambda: jade.sign_shrincs(path=PATH, message=MESSAGE, swn=swn, use_cache=False)),
        timed(lambda: jade.sign_shrincs(path=PATH, message=MESSAGE, swn=swn), runs))


def bench_xmss(jade, runs):
    keygen = timed(lambda: jade.gen_xmss_key(bytes=bytes(32)))
    jade.sign_xmss(path=PATH, message=MESSAGE)  # the first signature also builds the benchmark key
    row('XMSS 2^10 (BDS)', keygen, None, timed(lambda: jade.sign_xmss(path=PATH, message=MESSAGE), runs))


def sign_bip(jade, **kwargs):
    start = time.perf_counter()
    sig = jade.sign_shrincs_bip(message=MESSAGE, **kwargs)
    seconds = time.perf_counter() - start
    assert jade.verify_shrincs_bip(message=MESSAGE, signature=sig), f'invalid SHRINCS-BIP signature for {kwargs}'
    return seconds


def bench_shrincs_bip(jade, shape, depth, name, multicore, runs):
    keygen = timed(lambda: jade.gen_shrincs_bip_key(bytes=bytes(32), shape=shape, depth=depth, multicore=multicore))
    uncached = sign_bip(jade, state_ctr=0, use_cache=False, multicore=multicore)
    # a balanced tree's cache is a BDS state, which signs counters in order
    counters = range(min(runs, 1 << depth)) if shape == 1 else [0] * runs
    cached = sum(sign_bip(jade, state_ctr=ctr, multicore=multicore) for ctr in counters) / len(counters)
    row(name, keygen, uncached, cached)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serialport', default='/dev/cu.usbmodem1234561')
    parser.add_argument('--runs', type=int, default=20, help='signatures per cached measurement')
    parser.add_argument('--shrincs-swn', type=int, default=2040, help='2040 for SHRINCS-B, 140 for L, 240 for W16')
    parser.add_argument('--bip-single-core', action='store_true')
    parser.add_argument('--skip', nargs='*', default=[], choices=['slh', 'shrincs', 'xmss', 'bip'])
    args = parser.parse_args()
    multicore = not args.bip_single_core

    jade = JadeAPI.create_serial(device=args.serialport)
    jade.connect()
    try:
        print('Please unlock your Jade (enter PIN on the device) to continue...')
        jade.auth_user('mainnet')

        print(f"\n{'':34s} {'keygen':>11} {'sign':>11} {'sign':>11}")
        print(f"{'ms':34s} {'':>11} {'no cache':>11} {'cache':>11}")

        if 'slh' not in args.skip:
            bench_slh_dsa(jade, True, 'SLH-DSA-SHA2-128s', args.runs)
            bench_slh_dsa(jade, False, 'SPHINCS+ 2^40', args.runs)
        if 'shrincs' not in args.skip:
            bench_shrincs_old(jade, args.shrincs_swn, args.runs)
        if 'xmss' not in args.skip:
            bench_xmss(jade, args.runs)
        if 'bip' not in args.skip:
            bench_shrincs_bip(jade, 0, 255, 'SHRINCS-BIP unbalanced 256', multicore, args.runs)
            bench_shrincs_bip(jade, 1, 10, 'SHRINCS-BIP balanced 2^10 (BDS)', multicore, args.runs)
            row('SHRINCS-BIP stateless', None,
                sign_bip(jade, use_cache=False, multicore=multicore), sign_bip(jade, multicore=multicore))
    finally:
        jade.disconnect()


if __name__ == '__main__':
    main()
