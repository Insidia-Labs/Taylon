import os
import subprocess


def clear():
    os.system("clear")


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], check=True)
