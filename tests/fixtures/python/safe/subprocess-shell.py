import subprocess


def build(target):
    subprocess.run(["make", target], check=True)


def status():
    return subprocess.check_output("git status --short", shell=True)


def explicit(cmd):
    return subprocess.run(cmd, shell=False)
