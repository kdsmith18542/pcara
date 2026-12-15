import os
from pathlib import Path


class Service:
    def risky(self, value):
        data = eval(value)
        handle = open("config.txt")
        return data, handle


def simple(x, y):
    if x and y:
        return x + y
    return x - y


def complicated(a, b, c):
    total = 0
    if a:
        total += 1
    if b:
        total += 1
    if c:
        total += 1
    for item in range(10):
        total += item
    while total < 5:
        total += 1
    if a and b:
        total += 1
    if b or c:
        total += 1
    try:
        total += 1
    except Exception:
        total += 1
    with open("x") as handle:
        total += len(handle.read())
    return total
