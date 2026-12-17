package main

import (
	"context"
	"os/exec"
)

func run(ctx context.Context, name string) {
	exec.Command("ls", name).Run()
	exec.Command("sh", "-c", "ls -la").Run()
	exec.CommandContext(ctx, "sh", "-c", "uptime").Output()
}
