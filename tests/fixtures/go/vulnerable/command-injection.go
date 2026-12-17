package main

import (
	"context"
	"os/exec"
)

func run(ctx context.Context, name string) {
	exec.Command("sh", "-c", "ls "+name).Run()                         // expect: go/command-injection
	exec.CommandContext(ctx, "/bin/bash", "-c", "cat "+name).Output() // expect: go/command-injection
}
