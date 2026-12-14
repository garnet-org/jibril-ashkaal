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

// How a container of the profile was attributed to its task: one of its
// processes carried the task ID, or it started within the task's run.

const (
	CICDContainerTaskMatchID   = "id"
	CICDContainerTaskMatchTime = "time"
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
	Code        CICDCode    `json:"code,omitzero" otel:"-" desc:"Where the task is defined: the line, and the file when it is not the job's code.file.path."`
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
	if t.IsZero() {
		return []byte("null"), nil
	}

	type plain CICDTask
	p := plain(t)
	p.ID = EscapeUntrusted(p.ID)
	p.Name = EscapeUntrusted(p.Name)
	p.DisplayName = EscapeUntrusted(p.DisplayName)
	p.Uses = EscapeUntrusted(p.Uses)
	p.Code.File.Path = EscapeUntrusted(p.Code.File.Path)
	p.Run.ID = EscapeUntrusted(p.Run.ID)
	p.Run.URL.Full = EscapeUntrusted(p.Run.URL.Full)
	return json.Marshal(p)
}

// CICDPipelineRun is one execution of the pipeline: a workflow run.

type CICDPipelineRun struct {
	ID       string  `json:"id,omitempty" otel:"cicd.pipeline.run.id" desc:"Identifier of the pipeline run."`
	Revision string  `json:"revision,omitempty" otel:"jibril.cicd.pipeline.run.revision" desc:"Commit the pipeline run executes: on a pull request, the merge of its branch into the one it targets."`
	Event    string  `json:"event,omitempty" otel:"jibril.cicd.pipeline.run.event" desc:"Event that triggered the pipeline run, as the provider names it: push, pull_request, schedule, workflow_dispatch and others."`
	URL      CICDURL `json:"url,omitzero" otel:"-" desc:"URL of the pipeline run in the provider's UI, exported as cicd.pipeline.run.url.full."`
}

func (r CICDPipelineRun) IsZero() bool {
	return r == CICDPipelineRun{}
}

// CICDJob is the job the tasks belong to. OpenTelemetry has no such level.

type CICDJob struct {
	Name     string               `json:"name,omitempty" otel:"jibril.cicd.pipeline.job.name" desc:"Job key in the pipeline file."`
	ID       string               `json:"id,omitempty" otel:"jibril.cicd.pipeline.job.id" desc:"Identifier of the job run, as in the provider's job URL and API."`
	Workflow CICDPipelineWorkflow `json:"workflow,omitzero" otel:"-" desc:"Workflow the job's tasks are defined in, when the job calls another one than the pipeline's. A task with no code.file.path of its own is in this file, else in the pipeline's workflow."`
}

func (j CICDJob) IsZero() bool {
	return j == CICDJob{}
}

// CICDPipelineWorkflow is a workflow file: the one the pipeline was started
// from, on the pipeline, or the one a job calls, on the job. OpenTelemetry
// has no attribute for a pipeline's definition.

type CICDPipelineWorkflow struct {
	Name       string   `json:"name,omitempty" otel:"jibril.cicd.pipeline.workflow.name" desc:"Name of the workflow."`
	Repository string   `json:"repository,omitempty" otel:"jibril.cicd.pipeline.workflow.repository" desc:"Repository of the workflow file, owner/name, when it is not the repository of vcs."`
	Revision   string   `json:"revision,omitempty" otel:"jibril.cicd.pipeline.workflow.revision" desc:"Commit the workflow file was read at."`
	Code       CICDCode `json:"code,omitzero" otel:"-" desc:"File that defines the workflow, in its repository."`
}

func (w CICDPipelineWorkflow) IsZero() bool {
	return w == CICDPipelineWorkflow{}
}

// CICDPipeline is the pipeline: a workflow on GitHub Actions.

type CICDPipeline struct {
	Name     string               `json:"name,omitempty" otel:"cicd.pipeline.name" desc:"Pipeline name."`
	Workflow CICDPipelineWorkflow `json:"workflow,omitzero" otel:"-" desc:"Workflow the pipeline was started from."`
	Run      CICDPipelineRun      `json:"run,omitzero" otel:"-" desc:"This execution of the pipeline."`
	Job      CICDJob              `json:"job,omitzero" otel:"-" desc:"Job the tasks belong to."`
	Task     *CICDTask            `json:"task,omitempty" otel:"-" desc:"Task of the process behind an event."`
	Tasks    []CICDTask           `json:"tasks,omitempty" otel:"-" desc:"Every task of the job, in a profile; a task's index is its position."`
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
		p.Workflow.IsZero() &&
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
	if p.IsZero() {
		return []byte("null"), nil
	}

	type plain CICDPipeline
	created := plain(p)
	created.Name = EscapeUntrusted(created.Name)
	for _, w := range []*CICDPipelineWorkflow{&created.Workflow, &created.Job.Workflow} {
		w.Name = EscapeUntrusted(w.Name)
		w.Repository = EscapeUntrusted(w.Repository)
		w.Revision = EscapeUntrusted(w.Revision)
		w.Code.File.Path = EscapeUntrusted(w.Code.File.Path)
	}
	created.Run.ID = EscapeUntrusted(created.Run.ID)
	created.Run.URL.Full = EscapeUntrusted(created.Run.URL.Full)
	created.Run.Revision = EscapeUntrusted(created.Run.Revision)
	created.Run.Event = EscapeUntrusted(created.Run.Event)
	created.Job.Name = EscapeUntrusted(created.Job.Name)
	created.Job.ID = EscapeUntrusted(created.Job.ID)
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
	if w.IsZero() {
		return []byte("null"), nil
	}

	type plain CICDWorker
	created := plain(w)
	created.Name = EscapeUntrusted(created.Name)
	return json.Marshal(created)
}

// CICDVCS is the repository the pipeline runs for and the reference it runs
// on, shaped after the OpenTelemetry vcs namespace. A pull request has a
// change and a base reference; its head is the branch of the pull request.

type CICDVCSProvider struct {
	Name string `json:"name,omitempty" otel:"vcs.provider.name" desc:"Version control provider (github)."`
}

type CICDVCSOwner struct {
	Name string `json:"name,omitempty" otel:"vcs.owner.name" desc:"Owner of the repository: the organization or the user."`
}

type CICDVCSRepository struct {
	Name string  `json:"name,omitempty" otel:"vcs.repository.name" desc:"Repository name, without its owner."`
	URL  CICDURL `json:"url,omitzero" otel:"-" desc:"URL of the repository, exported as vcs.repository.url.full."`
}

type CICDVCSRefHead struct {
	Name     string `json:"name,omitempty" otel:"vcs.ref.head.name" desc:"Branch or tag the pipeline runs on; for a pull request, its branch."`
	Type     string `json:"type,omitempty" otel:"vcs.ref.head.type" desc:"Type of the reference: branch or tag."`
	Revision string `json:"revision,omitempty" otel:"vcs.ref.head.revision" desc:"Commit of the reference; for a pull request, the last commit of its branch."`
}

type CICDVCSRefBase struct {
	Name     string `json:"name,omitempty" otel:"vcs.ref.base.name" desc:"Branch a pull request is to be merged into; absent otherwise."`
	Revision string `json:"revision,omitempty" otel:"vcs.ref.base.revision" desc:"Commit of that branch the pull request is compared with."`
}

type CICDVCSRef struct {
	Head CICDVCSRefHead `json:"head,omitzero" otel:"-" desc:"Reference the pipeline runs on."`
	Base CICDVCSRefBase `json:"base,omitzero" otel:"-" desc:"Reference a pull request targets."`
}

type CICDVCSChange struct {
	ID string `json:"id,omitempty" otel:"vcs.change.id" desc:"Number of the pull request the pipeline runs for; absent when it runs for none."`
}

type CICDVCS struct {
	Provider   CICDVCSProvider   `json:"provider,omitzero" otel:"-" desc:"Version control provider."`
	Owner      CICDVCSOwner      `json:"owner,omitzero" otel:"-" desc:"Owner of the repository."`
	Repository CICDVCSRepository `json:"repository,omitzero" otel:"-" desc:"Repository the pipeline runs for."`
	Ref        CICDVCSRef        `json:"ref,omitzero" otel:"-" desc:"Reference the pipeline runs on, and the one a pull request targets."`
	Change     CICDVCSChange     `json:"change,omitzero" otel:"-" desc:"Pull request the pipeline runs for."`
}

func (v CICDVCS) IsZero() bool {
	return v == CICDVCS{}
}

// A branch is named by whoever pushes it, a pull request author included.

func (v CICDVCS) MarshalJSON() ([]byte, error) {
	if v.IsZero() {
		return []byte("null"), nil
	}

	type plain CICDVCS
	p := plain(v)
	p.Provider.Name = EscapeUntrusted(p.Provider.Name)
	p.Owner.Name = EscapeUntrusted(p.Owner.Name)
	p.Repository.Name = EscapeUntrusted(p.Repository.Name)
	p.Repository.URL.Full = EscapeUntrusted(p.Repository.URL.Full)
	p.Ref.Head.Name = EscapeUntrusted(p.Ref.Head.Name)
	p.Ref.Head.Type = EscapeUntrusted(p.Ref.Head.Type)
	p.Ref.Head.Revision = EscapeUntrusted(p.Ref.Head.Revision)
	p.Ref.Base.Name = EscapeUntrusted(p.Ref.Base.Name)
	p.Ref.Base.Revision = EscapeUntrusted(p.Ref.Base.Revision)
	p.Change.ID = EscapeUntrusted(p.Change.ID)
	return json.Marshal(p)
}

// CICD is the scenario itself.

type CICD struct {
	Provider string       `json:"provider,omitempty" otel:"jibril.cicd.provider" desc:"CI/CD system the pipeline runs on (github)."`
	VCS      CICDVCS      `json:"vcs,omitzero" otel:"-" desc:"Repository and reference the pipeline runs for, in a profile."`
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
		c.VCS.IsZero() &&
		c.Pipeline.IsZero() &&
		c.Worker.IsZero()
}

func (c CICD) MarshalJSON() ([]byte, error) {
	if c.IsZero() {
		return []byte("null"), nil
	}

	type plain CICD
	return json.Marshal(plain(c))
}

func (c CICD) MarshalJSONMap() (map[string]any, error) {
	if c.IsZero() {
		return nil, nil
	}
	m := make(map[string]any)
	if c.Provider != "" {
		m["provider"] = c.Provider
	}
	putMap(m, "vcs", c.VCS.jsonMap())
	putMap(m, "pipeline", c.Pipeline.jsonMap())
	worker := make(map[string]any)
	putEscaped(worker, "name", c.Worker.Name)
	putMap(m, "worker", worker)
	return m, nil
}

// The maps below mirror the JSON of their type key for key.

func putEscaped(m map[string]any, key, value string) {
	if value != "" {
		m[key] = EscapeUntrusted(value)
	}
}

func putMap(m map[string]any, key string, value map[string]any) {
	if len(value) > 0 {
		m[key] = value
	}
}

func (u CICDURL) jsonMap() map[string]any {
	m := make(map[string]any)
	putEscaped(m, "full", u.Full)
	return m
}

func (c CICDCode) jsonMap() map[string]any {
	m := make(map[string]any)
	file := make(map[string]any)
	putEscaped(file, "path", c.File.Path)
	putMap(m, "file", file)
	if c.Line.Number != 0 {
		m["line"] = map[string]any{"number": c.Line.Number}
	}
	return m
}

func (n CICDStepNumbers) jsonMap() map[string]any {
	m := make(map[string]any)
	if n.Pre != 0 {
		m["pre"] = n.Pre
	}
	if n.Main != 0 {
		m["main"] = n.Main
	}
	if n.Post != 0 {
		m["post"] = n.Post
	}
	return m
}

func (r CICDTaskRun) jsonMap() map[string]any {
	m := make(map[string]any)
	putEscaped(m, "id", r.ID)
	if r.Result != "" {
		m["result"] = r.Result
	}
	putMap(m, "url", r.URL.jsonMap())
	putMap(m, "step_numbers", r.StepNumbers.jsonMap())
	if !r.StartedAt.IsZero() {
		m["started_at"] = r.StartedAt
	}
	if !r.CompletedAt.IsZero() {
		m["completed_at"] = r.CompletedAt
	}
	return m
}

func (t CICDTask) jsonMap() map[string]any {
	m := make(map[string]any)
	if t.Index != nil {
		m["index"] = *t.Index
	}
	putEscaped(m, "id", t.ID)
	putEscaped(m, "name", t.Name)
	putEscaped(m, "display_name", t.DisplayName)
	putEscaped(m, "uses", t.Uses)
	putMap(m, "code", t.Code.jsonMap())
	putMap(m, "run", t.Run.jsonMap())
	return m
}

func (w CICDPipelineWorkflow) jsonMap() map[string]any {
	m := make(map[string]any)
	putEscaped(m, "name", w.Name)
	putEscaped(m, "repository", w.Repository)
	putEscaped(m, "revision", w.Revision)
	putMap(m, "code", w.Code.jsonMap())
	return m
}

func (p CICDPipeline) jsonMap() map[string]any {
	m := make(map[string]any)
	putEscaped(m, "name", p.Name)
	putMap(m, "workflow", p.Workflow.jsonMap())

	run := make(map[string]any)
	putEscaped(run, "id", p.Run.ID)
	putEscaped(run, "revision", p.Run.Revision)
	putEscaped(run, "event", p.Run.Event)
	putMap(run, "url", p.Run.URL.jsonMap())
	putMap(m, "run", run)

	job := make(map[string]any)
	putEscaped(job, "name", p.Job.Name)
	putEscaped(job, "id", p.Job.ID)
	putMap(job, "workflow", p.Job.Workflow.jsonMap())
	putMap(m, "job", job)

	if p.Task != nil {
		putMap(m, "task", p.Task.jsonMap())
	}
	if len(p.Tasks) > 0 {
		tasks := make([]any, len(p.Tasks))
		for i, t := range p.Tasks {
			// An empty task is null, as in the JSON.
			if !t.IsZero() {
				tasks[i] = t.jsonMap()
			}
		}
		m["tasks"] = tasks
	}
	return m
}

func (v CICDVCS) jsonMap() map[string]any {
	m := make(map[string]any)

	provider := make(map[string]any)
	putEscaped(provider, "name", v.Provider.Name)
	putMap(m, "provider", provider)

	owner := make(map[string]any)
	putEscaped(owner, "name", v.Owner.Name)
	putMap(m, "owner", owner)

	repository := make(map[string]any)
	putEscaped(repository, "name", v.Repository.Name)
	putMap(repository, "url", v.Repository.URL.jsonMap())
	putMap(m, "repository", repository)

	head := make(map[string]any)
	putEscaped(head, "name", v.Ref.Head.Name)
	putEscaped(head, "type", v.Ref.Head.Type)
	putEscaped(head, "revision", v.Ref.Head.Revision)
	base := make(map[string]any)
	putEscaped(base, "name", v.Ref.Base.Name)
	putEscaped(base, "revision", v.Ref.Base.Revision)
	ref := make(map[string]any)
	putMap(ref, "head", head)
	putMap(ref, "base", base)
	putMap(m, "ref", ref)

	change := make(map[string]any)
	putEscaped(change, "id", v.Change.ID)
	putMap(m, "change", change)

	return m
}
