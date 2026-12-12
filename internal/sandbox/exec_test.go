package sandbox

import (
	"context"
	"reflect"
	"testing"
)

func TestCommand_Direct(t *testing.T) {
	cmd := Command(context.Background(), Config{}, "nmap", "-p", "80", "example.com")
	want := []string{"nmap", "-p", "80", "example.com"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

// TestCommand_ExplicitLocalTransport asserts an explicitly-pinned local
// transport yields the same native argv as the zero value, independent of Enabled.
func TestCommand_ExplicitLocalTransport(t *testing.T) {
	cmd := Command(context.Background(), Config{Enabled: true, Transport: TransportLocal}, "nmap", "-p", "80", "example.com")
	want := []string{"nmap", "-p", "80", "example.com"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

// TestCommand_ExplicitDockerTransport asserts an explicitly-pinned docker
// transport routes to docker argv even when Enabled is false.
func TestCommand_ExplicitDockerTransport(t *testing.T) {
	cmd := Command(context.Background(), Config{Enabled: false, Transport: TransportDocker}, "id")
	want := []string{"docker", "exec", "--interactive=false", "tester-harness-sandbox", "id"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

func TestCommand_Sandboxed_Defaults(t *testing.T) {
	cmd := Command(context.Background(), Config{Enabled: true}, "nmap", "-p", "80", "example.com")
	want := []string{"docker", "exec", "--interactive=false", "tester-harness-sandbox", "nmap", "-p", "80", "example.com"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

func TestCommand_Sandboxed_OverriddenContainerAndBin(t *testing.T) {
	cfg := Config{Enabled: true, ContainerName: "alt-sandbox", DockerBin: "podman"}
	cmd := Command(context.Background(), cfg, "ls")
	want := []string{"podman", "exec", "--interactive=false", "alt-sandbox", "ls"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}

func TestShellCommand_Direct_WithWorkdir(t *testing.T) {
	cmd := ShellCommand(context.Background(), Config{}, "sh", "echo hi", "/tmp")
	wantArgs := []string{"sh", "-c", "echo hi"}
	if !reflect.DeepEqual(cmd.Args, wantArgs) {
		t.Fatalf("Args = %v, want %v", cmd.Args, wantArgs)
	}
	if cmd.Dir != "/tmp" {
		t.Fatalf("Dir = %q, want /tmp", cmd.Dir)
	}
}

func TestShellCommand_Sandboxed_WithWorkdir(t *testing.T) {
	cmd := ShellCommand(context.Background(), Config{Enabled: true}, "bash", "ls", "/workspace")
	want := []string{"docker", "exec", "--interactive=false", "-w", "/workspace", "tester-harness-sandbox", "bash", "-c", "ls"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
	if cmd.Dir != "" {
		t.Fatalf("Dir = %q, want empty (workdir handled by docker -w)", cmd.Dir)
	}
}

func TestShellCommand_Sandboxed_NoWorkdir(t *testing.T) {
	cmd := ShellCommand(context.Background(), Config{Enabled: true}, "sh", "uname -a", "")
	want := []string{"docker", "exec", "--interactive=false", "tester-harness-sandbox", "sh", "-c", "uname -a"}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("Args = %v, want %v", cmd.Args, want)
	}
}
