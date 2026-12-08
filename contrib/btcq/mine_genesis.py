#!/usr/bin/env python3
"""Mine a genesis block for BTCQ (Bitcoin Quantum Proof).

Usage:
  mine_genesis.py --message "..." [--time UNIX] [--bits 1d00ffff] [--script 6a] [--reward 5000000000]
  mine_genesis.py --selftest     # reproduces Bitcoin's original genesis block
"""
import argparse, hashlib, multiprocessing as mp, struct, sys, time

def dsha(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def push(data):
    n = len(data)
    if n < 0x4c: return bytes([n]) + data
    if n <= 0xff: return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data

def varint(n):
    assert n < 0xfd
    return bytes([n])

def coinbase_tx(message, script, reward):
    script_sig = push(bytes.fromhex("ffff001d")) + push(b"\x04") + push(message.encode())
    tx = struct.pack("<i", 1) + varint(1)
    tx += b"\x00" * 32 + b"\xff\xff\xff\xff" + varint(len(script_sig)) + script_sig + b"\xff\xff\xff\xff"
    tx += varint(1) + struct.pack("<q", reward) + varint(len(script)) + script
    tx += struct.pack("<I", 0)
    return tx

def target_from_bits(bits):
    exp, mant = bits >> 24, bits & 0xffffff
    return mant << (8 * (exp - 3))

def worker(args):
    prefix76, target, start, end = args
    base = hashlib.sha256(prefix76[:64])
    tail = prefix76[64:]
    pack = struct.Struct("<I").pack
    for nonce in range(start, end):
        h = base.copy(); h.update(tail + pack(nonce))
        d = hashlib.sha256(h.digest()).digest()
        if d[31] == 0 and int.from_bytes(d, "little") <= target:
            return nonce
    return None

def mine(message, ntime, bits, script, reward, procs):
    tx = coinbase_tx(message, script, reward)
    merkle = dsha(tx)
    target = target_from_bits(bits)
    while True:
        prefix = struct.pack("<i", 1) + b"\x00" * 32 + merkle + struct.pack("<II", ntime, bits)
        chunk = 1 << 22
        jobs = [(prefix, target, s, min(s + chunk, 1 << 32)) for s in range(0, 1 << 32, chunk)]
        t0 = time.time()
        with mp.Pool(procs) as pool:
            for i, res in enumerate(pool.imap(worker, jobs)):
                if res is not None:
                    pool.terminate()
                    header = prefix + struct.pack("<I", res)
                    return ntime, res, dsha(header)[::-1].hex(), merkle[::-1].hex(), tx.hex()
                if i % 64 == 63:
                    done = (i + 1) * chunk
                    print(f"  time={ntime} tried {done/1e6:.0f}M ({done/(time.time()-t0)/1e6:.1f} MH/s)", file=sys.stderr)
        print(f"  no nonce for time={ntime}, incrementing time", file=sys.stderr)
        ntime += 1

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--message")
    ap.add_argument("--time", type=int, default=int(time.time()))
    ap.add_argument("--bits", default="1d00ffff")
    ap.add_argument("--script", default="6a", help="output script hex (default OP_RETURN: unspendable)")
    ap.add_argument("--reward", type=int, default=50 * 100_000_000)
    ap.add_argument("--procs", type=int, default=mp.cpu_count())
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        tx = coinbase_tx("The Times 03/Jan/2009 Chancellor on brink of second bailout for banks",
            bytes.fromhex("41" + "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f" + "ac"),
            50 * 100_000_000)
        merkle = dsha(tx)
        hdr = struct.pack("<i", 1) + b"\x00"*32 + merkle + struct.pack("<III", 1231006505, 0x1d00ffff, 2083236893)
        h = dsha(hdr)[::-1].hex()
        assert merkle[::-1].hex() == "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", merkle[::-1].hex()
        assert h == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", h
        print("selftest OK: Bitcoin genesis reproduced"); return
    if not a.message: ap.error("--message required")
    # Consensus: a coinbase scriptSig is 2 to 100 bytes. Here it is 7 bytes of prefix plus the
    # message push (1 or 2 bytes of opcode and length), so the message can be at most 91 bytes.
    script_sig_len = len(coinbase_tx(a.message, b"", 0)) - (4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 4)
    if script_sig_len > 100:
        ap.error(f"message is {len(a.message.encode())} bytes; the coinbase scriptSig would be {script_sig_len} bytes, over the 100-byte limit (max 91-byte message)")
    ntime, nonce, h, merkle, tx = mine(a.message, a.time, int(a.bits, 16), bytes.fromhex(a.script), a.reward, a.procs)
    print(f"message = {a.message}\nnTime   = {ntime}\nnNonce  = {nonce}\nnBits   = 0x{a.bits}\nhash    = {h}\nmerkle  = {merkle}\ncoinbase tx = {tx}")

if __name__ == "__main__":
    main()
