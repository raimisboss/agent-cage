//go:build !darwin

package main

// hideStartupEnv does nothing here. On Linux the sandbox gives the wrapped program its own
// process namespace, so it can't see agent-cage or the environment agent-cage started with.
func hideStartupEnv() error { return nil }
