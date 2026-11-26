package ongoing

import (
	"encoding/json"
	"time"
)

// CI/CD scenario, shaped after the OpenTelemetry CI/CD conventions: the path
// of a field is the name of its attribute, given exactly by its otel tag. On
// GitHub Actions the pipeline is the workflow and a task is a step.

// CI/CD providers.

const CICDProviderGitHub = "github"

// Results of a task run, the well-known values of
// cicd.pipeline.task.run.result.

const (
	CICDResultSuccess      = "success"
	CICDResultFailure      = "failure"
	CICDResultError        = "error"
	CICDResultTimeout      = "timeout"
	CICDResultCancellation = "cancellation"
	CICDResultSkip         = "skip"
)

// How a task was found for a process that carried no task ID: by its start
// time, or by its container, recognized by ID. A container name can be
// reused, so it is never matched on.

const (
	CICDTaskMatchTime        = "time"
	CICDTaskMatchContainerID = "container_id"
)

// How the container of a container match was attributed to the task: one of
// its processes carried the task ID, or it started within the task's run.

const (
	CICDMatchContainerByID   = "id"
	CICDMatchContainerByTime = "time"
)

// CICDStepNumbers holds the positions of a task in the step list of its job,
// as the provider numbers them: an action takes up to three, one per phase.

type CICDStepNumbers struct {
	Pre  uint32 `json:"pre,omitempty" otel:"jibril.cicd.pipeline.task.run.step_numbers.pre" desc:"Number of the task's pre step in the job's step list."`
	Main uint32 `json:"main,omitempty" otel:"jibril.cicd.pipeline.task.run.step_numbers.main" desc:"Number of the task itself in the job's step list, as in the #step:<number> part of a GitHub job URL."`
	Post uint32 `json:"post,omitempty" otel:"jibril.cicd.pipeline.task.run.step_numbers.post" desc:"Number of the task's post step in the job's step list."`
}

func (n CICDStepNumbers) IsZero() bool {
	return n == CICDStepNumbers{}
}

// CICDURL is a link, shaped after the OpenTelemetry url namespace.

type CICDURL struct {
	Full string `json:"full,omitempty" otel:"url.full" desc:"Absolute URL, without credentials."`
}

func (u CICDURL) IsZero() bool {
	return u == CICDURL{}
}

// CICDCode is where a task is defined, shaped after the OpenTelemetry code
// namespace.

type CICDCodeFile struct {
	Path string `json:"path,omitempty" otel:"code.file.path" desc:"Path of the pipeline file that defines the task, in its repository."`
}

type CICDCodeLine struct {
	Number uint32 `json:"number,omitempty" otel:"code.line.number" desc:"Line of the task in the file, starting at 1."`
}

type CICDCode struct {
	File CICDCodeFile `json:"file,omitzero" otel:"-" desc:"File that defines the task."`
	Line CICDCodeLine `json:"line,omitzero" otel:"-" desc:"Line of the task in the file."`
}

func (f CICDCodeFile) IsZero() bool {
	return f == CICDCodeFile{}
}

func (l CICDCodeLine) IsZero() bool {
	return l == CICDCodeLine{}
}

func (c CICDCode) IsZero() bool {
	return c == CICDCode{}
}

// CICDTaskRun is one execution of a task, known from the provider's API.

type CICDTaskRun struct {
	ID          string          `json:"id,omitempty" otel:"cicd.pipeline.task.run.id" desc:"Identifier of the task run, unique within the pipeline run: the job ID and the task ID."`
	Result      string          `json:"result,omitempty" otel:"cicd.pipeline.task.run.result" desc:"Result of the task run: success, failure, error, timeout, cancellation or skip; absent while it runs."`
	URL         CICDURL         `json:"url,omitzero" otel:"-" desc:"URL of the task run in the provider's UI, exported as cicd.pipeline.task.run.url.full."`
	StepNumbers CICDStepNumbers `json:"step_numbers,omitzero" otel:"-" desc:"Positions of the task in the job's step list."`
	StartedAt   time.Time       `json:"started_at,omitzero" otel:"-" desc:"Time the task's main phase started, as the provider reports it."`
	CompletedAt time.Time       `json:"completed_at,omitzero" otel:"-" desc:"Time the task's main phase completed, as the provider reports it."`
}

func (r CICDTaskRun) IsZero() bool {
	return r == CICDTaskRun{}
}

// CICDTask is a task of the pipeline: a step of the job on GitHub Actions.

type CICDTask struct {
	Index       *uint32     `json:"index,omitempty" otel:"jibril.cicd.pipeline.task.index" desc:"Position of the task in the profile's tasks list, starting at 0; process trees refer to it by cicd.pipeline.task_index."`
	ID          string      `json:"id,omitempty" otel:"jibril.cicd.pipeline.task.id" desc:"Task identifier, unique within its job: on GitHub the GITHUB_ACTION value its processes carry."`
	Name        string      `json:"name,omitempty" otel:"cicd.pipeline.task.name" desc:"Task name as written in the pipeline file, expressions not evaluated."`
	DisplayName string      `json:"display_name,omitempty" otel:"cicd.pipeline.task.name" desc:"Task name as the provider displays it for this run, when it differs from name; preferred over name."`
	Uses        string      `json:"uses,omitempty" otel:"jibril.cicd.pipeline.task.uses" desc:"Action the task runs, its uses value verbatim; absent for a task that runs a script."`
	Code        CICDCode    `json:"code,omitzero" otel:"-" desc:"Where the task is defined: the pipeline file and the line."`
	Run         CICDTaskRun `json:"run,omitzero" otel:"-" desc:"This execution of the task."`
}

func (t CICDTask) Clone() CICDTask {
	if t.Index != nil {
		index := *t.Index
		t.Index = &index
	}
	return t
}

func (t CICDTask) IsZero() bool {
	return t.Index == nil &&
		t.ID == "" &&
		t.Name == "" &&
		t.DisplayName == "" &&
		t.Uses == "" &&
		t.Code.IsZero() &&
		t.Run.IsZero()
}

// The strings come from the pipeline file and from process environments:
// they are escaped when encoded, whoever filled the task.

func (t CICDTask) MarshalJSON() ([]byte, error) {
	type plain CICDTask
	p := plain(t)
	p.ID = EscapeUntrusted(p.ID)
	p.Name = EscapeUntrusted(p.Name)
	p.DisplayName = EscapeUntrusted(p.DisplayName)
	p.Uses = EscapeUntrusted(p.Uses)
	p.Code.File.Path = EscapeUntrusted(p.Code.File.Path)
	p.Run.ID = EscapeUntrusted(p.Run.ID)
	return json.Marshal(p)
}

// CICDPipelineRun is one execution of the pipeline: a workflow run.

type CICDPipelineRun struct {
	ID  string  `json:"id,omitempty" otel:"cicd.pipeline.run.id" desc:"Identifier of the pipeline run."`
	URL CICDURL `json:"url,omitzero" otel:"-" desc:"URL of the pipeline run in the provider's UI, exported as cicd.pipeline.run.url.full."`
}

func (r CICDPipelineRun) IsZero() bool {
	return r == CICDPipelineRun{}
}

// CICDJob is the job the tasks belong to. OpenTelemetry has no such level.

type CICDJob struct {
	Name string `json:"name,omitempty" otel:"jibril.cicd.pipeline.job.name" desc:"Job key in the pipeline file."`
	ID   string `json:"id,omitempty" otel:"jibril.cicd.pipeline.job.id" desc:"Identifier of the job run, as in the provider's job URL and API."`
}

func (j CICDJob) IsZero() bool {
	return j == CICDJob{}
}

// CICDPipeline is the pipeline: a workflow on GitHub Actions.

type CICDPipeline struct {
	Name  string          `json:"name,omitempty" otel:"cicd.pipeline.name" desc:"Pipeline name."`
	Run   CICDPipelineRun `json:"run,omitzero" otel:"-" desc:"This execution of the pipeline."`
	Job   CICDJob         `json:"job,omitzero" otel:"-" desc:"Job the tasks belong to."`
	Task  *CICDTask       `json:"task,omitempty" otel:"-" desc:"Task of the process behind an event."`
	Tasks []CICDTask      `json:"tasks,omitempty" otel:"-" desc:"Every task of the job, in a profile; a task's index is its position."`
}

func (p CICDPipeline) Clone() CICDPipeline {
	if p.Task != nil {
		task := p.Task.Clone()
		p.Task = &task
	}
	if p.Tasks != nil {
		tasks := make([]CICDTask, len(p.Tasks))
		for i, t := range p.Tasks {
			tasks[i] = t.Clone()
		}
		p.Tasks = tasks
	}
	return p
}

func (p CICDPipeline) IsZero() bool {
	return p.Name == "" &&
		p.Run.IsZero() &&
		p.Job.IsZero() &&
		(p.Task == nil || p.Task.IsZero()) &&
		len(p.Tasks) == 0
}

// AddTask appends a task to the pipeline's list and returns its index, which
// the task carries too. Tasks are added in the order of the job.

func (p *CICDPipeline) AddTask(task CICDTask) uint32 {
	index := uint32(len(p.Tasks))
	task.Index = &index
	p.Tasks = append(p.Tasks, task)
	return index
}

func (p CICDPipeline) MarshalJSON() ([]byte, error) {
	type plain CICDPipeline
	created := plain(p)
	created.Name = EscapeUntrusted(created.Name)
	created.Job.Name = EscapeUntrusted(created.Job.Name)
	// An empty task is omitted, as a nil one.
	if created.Task != nil && created.Task.IsZero() {
		created.Task = nil
	}
	return json.Marshal(created)
}

// CICDWorker is the machine that runs the job: the runner.

type CICDWorker struct {
	Name string `json:"name,omitempty" otel:"cicd.worker.name" desc:"Name of the worker running the job."`
}

func (w CICDWorker) IsZero() bool {
	return w == CICDWorker{}
}

func (w CICDWorker) MarshalJSON() ([]byte, error) {
	type plain CICDWorker
	created := plain(w)
	created.Name = EscapeUntrusted(created.Name)
	return json.Marshal(created)
}

// CICD is the scenario itself.

type CICD struct {
	Provider string       `json:"provider,omitempty" otel:"jibril.cicd.provider" desc:"CI/CD system the pipeline runs on (github)."`
	Pipeline CICDPipeline `json:"pipeline,omitzero" otel:"-" desc:"Pipeline, its run, its job and its tasks."`
	Worker   CICDWorker   `json:"worker,omitzero" otel:"-" desc:"Worker running the job."`
}

func (c CICD) Type() string {
	return string(ScenarioTypeCICD)
}

func (c CICD) Clone() ScenarioType {
	c.Pipeline = c.Pipeline.Clone()
	return c
}

func (c CICD) IsZero() bool {
	return c.Provider == "" &&
		c.Pipeline.IsZero() &&
		c.Worker.IsZero()
}

func (c CICD) MarshalJSONMap() (map[string]any, error) {
	if c.IsZero() {
		return nil, nil
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	m := make(map[string]any)
	if err := json.Unmarshal(encoded, &m); err != nil {
		return nil, err
	}
	return m, nil
}
