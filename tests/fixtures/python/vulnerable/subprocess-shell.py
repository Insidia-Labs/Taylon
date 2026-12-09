import subprocess
import subprocess as sp
from subprocess import Popen


def build(target):
    subprocess.run(f"make {target}", shell=True)  # expect: py/subprocess-shell


def grep(pattern, path):
    return sp.check_output("grep " + pattern + " " + path, shell=True)  # expect: py/subprocess-shell


def spawn(cmd):
    return Popen(cmd, shell=True)  # expect: py/subprocess-shell
