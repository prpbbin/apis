#!/usr/bin/env python3
"""Дверь. Запуск:  python3 door.py     (потом введите то, что знаете)"""
import glob, hashlib, hmac, io, os, sys, zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUNDS, CHUNK = 2000000, 1 << 20


def clean(words):
    return "".join(c for c in words.upper() if c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def lift(key, body):
    out = bytearray()
    for n in range(0, len(body), CHUNK):
        part = body[n:n + CHUNK]
        pad = hashlib.pbkdf2_hmac("sha256", key, b"%d" % (n // CHUNK), 1, len(part))
        out += (int.from_bytes(part, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(part), "big")
    return bytes(out)


def main():
    word = clean(" ".join(sys.argv[1:]) or input("? "))
    keys = {}
    for path in sorted(glob.glob(os.path.join(HERE, "sealed", "*"))):
        number = os.path.basename(path)
        data = open(path, "rb").read()
        salt, mark, body = data[:16], data[16:48], data[48:]
        if word and salt not in keys:
            keys[salt] = hashlib.pbkdf2_hmac("sha256", word.encode(), salt, ROUNDS, 32)
        if not word or not hmac.compare_digest(hashlib.sha256(keys[salt] + b"mark" + number.encode()).digest(), mark):
            continue
        room = lift(keys[salt], body)
        if room[:4] == b"wait":
            hour = os.path.join(HERE, "hours", number)
            key = bytes.fromhex(open(hour).read().strip()) if os.path.exists(hour) else b""
            if hashlib.sha256(key + b"mark").digest() != room[5:37]:
                print("Верно. Но час ещё не пришёл. Эта дверь откроется в день %d. Тогда возьмите самую новую копию дома." % room[4])
                return 0
            room = lift(key, room[37:])
        with zipfile.ZipFile(io.BytesIO(room)) as z:
            z.extractall(os.path.join(HERE, "rooms", number))
        print("Дверь открывается. rooms/%s/ru/index.html" % number)
        return 0
    print("Ничего не движется.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
