// Copyright 2025 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package buildtools

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"cloudeng.io/cmdutil/cmdrunner"
)

// StepRunnerOption configures a StepRunner.
type StepRunnerOption func(o *stepRunnerOptions)

func WithStepTiming(timing bool) StepRunnerOption {
	return func(o *stepRunnerOptions) {
		o.timing = timing
	}
}

// WithStepVerbose configures the StepRunner to print each step as it is run,
// including the step that fails, without the timing information that
// WithStepTiming adds.
func WithStepVerbose(verbose bool) StepRunnerOption {
	return func(o *stepRunnerOptions) {
		o.verbose = verbose
	}
}

type stepRunnerOptions struct {
	timing  bool
	verbose bool
}

// StepRunner manages and executes a series of Steps.
type StepRunner struct {
	options stepRunnerOptions
	steps   []Step
}

// NewRunner creates a new StepRunner with the provided options.
func NewRunner(opts ...StepRunnerOption) *StepRunner {
	var options stepRunnerOptions
	for _, opt := range opts {
		opt(&options)
	}
	return &StepRunner{options: options}
}

// Step represents a single operation that can be executed by the StepRunner.
type Step interface {
	// Run executes the step.
	Run(context.Context, *CommandRunner) (StepResult, error)
}

// AddSteps adds one or more steps to the StepRunner.
func (r *StepRunner) AddSteps(steps ...Step) *StepRunner {
	r.steps = append(r.steps, steps...)
	return r
}

// StepResult captures the outcome of a single Step, backed by cmdrunner.Result.
type StepResult struct {
	res cmdrunner.Result
}

func NewStepResult(executable string, args []string, output []byte, err error) StepResult {
	return StepResult{
		res: cmdrunner.Result{
			Spec: cmdrunner.Spec{
				Name: executable,
				Args: args,
			},
			Stdout: output,
			Err:    err,
		},
	}
}

func (le *StepResult) Executable() string {
	return le.res.Spec.Name
}

func (le *StepResult) Args() []string {
	return le.res.Spec.Args
}

func (le *StepResult) CommandLine() string {
	return le.res.CommandLine()
}

func (le *StepResult) Output() string {
	if len(le.res.Stderr) == 0 {
		return le.res.Output()
	}
	return string(le.res.Stdout) + string(le.res.Stderr)
}

func (le *StepResult) String() string {
	return le.res.String()
}

func (le *StepResult) Error() error {
	return le.res.Err
}

func (le *StepResult) Duration() time.Duration {
	return le.res.Duration
}

// RunResult captures the outcome of running the steps.
type RunResult []StepResult

// Error returns the last error encountered, if any.
func (r RunResult) Error() error {
	if len(r) == 0 {
		return nil
	}
	return r[len(r)-1].Error()
}

// Run executes all added steps in sequence and returns a RunResult.
func (r *StepRunner) Run(ctx context.Context, cmdRunner *CommandRunner) RunResult {
	var log RunResult
	start := time.Now()
	for i, step := range r.steps {
		result, err := step.Run(ctx, cmdRunner)
		log = append(log, result)
		// Report the step before acting on its error, so that a failing step is
		// shown rather than being the one step that is not.
		switch {
		case r.options.timing:
			fmt.Fprintf(os.Stderr, "  step: %d: %v: %v\n", i, result.Duration(), result.CommandLine())
		case r.options.verbose:
			fmt.Fprintf(os.Stderr, "  step: %d: %v\n", i, result.CommandLine())
		}
		if err != nil {
			if r.options.timing || r.options.verbose {
				fmt.Fprintf(os.Stderr, "  step: %d: failed: %v\n", i, err)
			}
			break
		}
	}
	if r.options.timing {
		fmt.Fprintf(os.Stderr, "total: %v\n", time.Since(start))
	}
	return log
}

// CommandRunnerOption configures a CommandRunner.
type CommandRunnerOption func(o *commandRunnerOptions)

type commandRunnerOptions struct {
	dryRun bool
	timing bool
	stdout io.Writer
	stderr io.Writer
}

// WithDryRun configures the CommandRunner to simulate command execution without actually running commands.
func WithDryRun(dryRun bool) CommandRunnerOption {
	return func(o *commandRunnerOptions) {
		o.dryRun = dryRun
	}
}

func WithCommandTiming(timing bool) CommandRunnerOption {
	return func(o *commandRunnerOptions) {
		o.timing = timing
	}
}

// CommandRunner executes system commands via cmdrunner.Executor.
type CommandRunner struct {
	options  commandRunnerOptions
	executor cmdrunner.Executor
}

// NewCommandRunner creates a new CommandRunner with the provided options.
func NewCommandRunner(opts ...CommandRunnerOption) *CommandRunner {
	var options commandRunnerOptions
	for _, opt := range opts {
		opt(&options)
	}
	var exec cmdrunner.Executor
	if options.dryRun {
		exec = cmdrunner.NewDryRunExecutor(nil)
	} else {
		var execOpts []cmdrunner.ProcessRunnerOption
		if options.stdout != nil {
			execOpts = append(execOpts, cmdrunner.WithDefaultStdout(options.stdout))
		}
		if options.stderr != nil {
			execOpts = append(execOpts, cmdrunner.WithDefaultStderr(options.stderr))
		}
		exec = cmdrunner.NewProcessRunner(execOpts...)
	}
	return &CommandRunner{
		options:  options,
		executor: exec,
	}
}

// WithStdout configures the CommandRunner to write standard output to the provided io.Writer.
func WithStdout(w io.Writer) CommandRunnerOption {
	return func(o *commandRunnerOptions) {
		o.stdout = w
	}
}

// WithStderr configures the CommandRunner to write standard error to the provided io.Writer.
func WithStderr(w io.Writer) CommandRunnerOption {
	return func(o *commandRunnerOptions) {
		o.stderr = w
	}
}

func (r *CommandRunner) DryRun() bool {
	return r.options.dryRun
}

// Run executes the specified command with arguments and returns the combined output and any error encountered.
func (r *CommandRunner) Run(ctx context.Context, name string, args ...string) (StepResult, error) {
	res, err := r.executor.Exec(ctx, cmdrunner.Spec{
		Name: name,
		Args: args,
		Dir:  CWDFromContext(ctx),
	})
	return StepResult{res: res}, err
}

func (r *CommandRunner) WriteFile(ctx context.Context, path string, data []byte, perm uint32) (string, error) {
	if r.options.dryRun {
		return fmt.Sprintf("write %d bytes to %q with perm %o", len(data), path, perm), nil
	}
	c := cmdrunner.New(cmdrunner.WithExecutor(r.executor)).
		RunSpec(ctx, cmdrunner.Spec{
			Name:  "tee",
			Args:  []string{path},
			Stdin: data,
		}).
		Run(ctx, "chmod", fmt.Sprintf("%o", perm), path)
	if err := c.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("wrote %d bytes to %q with perm %o", len(data), path, perm), nil
}

// StepFunc is a helper to create Steps from functions.
func StepFunc(f func(context.Context, *CommandRunner) (StepResult, error)) Step {
	return stepFunc(f)
}

type stepFunc func(context.Context, *CommandRunner) (StepResult, error)

func (s stepFunc) Run(ctx context.Context, cmdRunner *CommandRunner) (StepResult, error) {
	return s(ctx, cmdRunner)
}

func NoopStep(detail string) Step {
	return StepFunc(func(_ context.Context, _ *CommandRunner) (StepResult, error) {
		return StepResult{res: cmdrunner.Result{Spec: cmdrunner.Spec{Name: "noop: " + detail}}}, nil
	})
}

func ErrorStep(err error, cmd string, args ...string) Step {
	return StepFunc(func(_ context.Context, _ *CommandRunner) (StepResult, error) {
		return NewStepResult(cmd, args, nil, err), err
	})
}

// ContextWithCWD returns a new context with the specified current
// working directory. CommandRunner will use this directory for
// executing commands.
func ContextWithCWD(ctx context.Context, cwd string) context.Context {
	return cmdrunner.ContextWithDir(ctx, cwd)
}

var processCWD string

func init() {
	var err error
	processCWD, err = os.Getwd()
	if err != nil {
		panic(fmt.Sprintf("failed to get current working directory: %v", err))
	}
}

// CWDFromContext retrieves the current working directory from the context,
// as set by ContextWithCWD. If no directory has been set in the context
// the function returns the process's current working directory at the time
// that this package was initialized. Note that this may differ from the actual
// current working directory of the process if it has changed since the package
// was initialized or if another package that was initialized earlier has
// changed the current working directory of the process.
func CWDFromContext(ctx context.Context) string {
	if cwd := cmdrunner.DirFromContext(ctx); cwd != "" {
		return cwd
	}
	return processCWD
}
