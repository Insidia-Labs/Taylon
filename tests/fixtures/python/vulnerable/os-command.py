import os
import subprocess
from os import popen as run_pipe


def ping(host):
    os.system("ping -c 1 " + host)  # expect: py/os-command


def listing(path):
    return run_pipe(f"ls {path}").read()  # expect: py/os-command


def shell_out(cmd):
    return subprocess.getoutput(cmd)  # expect: py/os-command
