package ongoing

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/assert/v2"
	"github.com/google/go-cmp/cmp"
)

func testCICDTask() CICDTask {
	return CICDTask{
		ID:          "__run_2",
		Name:        "Test on ${{ matrix.os }}",
		DisplayName: "Test on ubuntu-24.04",
		Code: CICDCode{
			File: CICDCodeFile{Path: ".github/workflows/ci.yaml"},
			Line: CICDCodeLine{Number: 36},
		},
		Run: CICDTaskRun{
			ID:          "62781234567/__run_2",
			Result:      CICDResultSuccess,
			URL:         CICDURL{Full: "https://github.com/acme/demo/actions/runs/1/job/62781234567#step:5:1"},
			StepNumbers: CICDStepNumbers{Main: 5},
			StartedAt:   time.Date(2026, 11, 27, 10, 2, 11, 0, time.UTC),
			CompletedAt: time.Date(2026, 11, 27, 10, 3, 40, 0, time.UTC),
		},
	}
}

func testCICD() CICD {
	c := CICD{
		Provider: CICDProviderGitHub,
		Pipeline: CICDPipeline{
			Name: "CI",
			Run: CICDPipelineRun{
				ID:  "21757549978",
				URL: CICDURL{Full: "https://github.com/acme/demo/actions/runs/21757549978"},
			},
			Job: CICDJob{Name: "test", ID: "62781234567"},
		},
		Worker: CICDWorker{Name: "GitHub Actions 5"},
	}
	c.Pipeline.AddTask(CICDTask{DisplayName: "Set up job"})
	c.Pipeline.AddTask(testCICDTask())
	return c
}

// Every field of the CI/CD scenario, and every field added to a process
// tree with it, declares its OpenTelemetry attribute: a convention's name, a
// jibril. custom name, or "-" for a field that only holds other fields.
func TestCICD_OTelTags(t *testing.T) {
	types := []any{
		CICD{}, CICDPipeline{}, CICDPipelineRun{}, CICDJob{}, CICDTask{},
		CICDTaskRun{}, CICDStepNumbers{}, CICDWorker{}, CICDURL{}, CICDCode{},
		CICDCodeFile{}, CICDCodeLine{}, ProcessContainer{},
		ProcessCICD{}, ProcessCICDPipeline{}, ProfileContainer{},
		ProfileContainerImage{}, ProfileContainerCICD{},
		ProfileContainerCICDPipeline{},
		CICDPipelineWorkflow{}, CICDVCS{}, CICDVCSProvider{}, CICDVCSOwner{},
		CICDVCSRepository{}, CICDVCSRef{}, CICDVCSRefHead{}, CICDVCSRefBase{},
		CICDVCSChange{},
	}
	// A preferred and a fallback source of one attribute, and the container
	// ID a process tree refers to its container by.
	shared := map[string]bool{
		"cicd.pipeline.task.name": true,
		"container.id":            true,
	}

	seen := map[string]string{}
	for _, v := range types {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			field := rt.Field(i)
			where := rt.Name() + "." + field.Name
			tag := field.Tag.Get("otel")
			assert.NotEqual(t, "", tag, "%s has no otel tag", where)
			assert.NotEqual(t, "", field.Tag.Get("desc"), "%s has no desc tag", where)
			if tag == "-" || shared[tag] {
				continue
			}
			// A custom attribute never borrows an OpenTelemetry namespace.
			known := strings.HasPrefix(tag, "cicd.") ||
				strings.HasPrefix(tag, "code.") ||
				strings.HasPrefix(tag, "url.") ||
				strings.HasPrefix(tag, "container.") ||
				strings.HasPrefix(tag, "vcs.") ||
				strings.HasPrefix(tag, "jibril.")
			assert.True(t, known, "%s: unexpected otel namespace %q", where, tag)
			assert.Equal(t, "", seen[tag], "%s shares %q", where, tag)
			seen[tag] = where
		}
	}

	added := map[string]string{
		"CICD":         "-",
		"CreationTime": "process.creation.time",
		"Container":    "-",
	}
	rt := reflect.TypeOf(ProcessTree{})
	for name, want := range added {
		field, ok := rt.FieldByName(name)
		assert.True(t, ok, name)
		assert.Equal(t, want, field.Tag.Get("otel"), name)
	}
}

// The path of a field in the JSON is its OpenTelemetry attribute name.
func TestCICD_MarshalJSON(t *testing.T) {
	b, err := json.Marshal(Scenarios{CICD: testCICD()})
	assert.NoError(t, err)
	assert.Equal(t, `{"cicd":{"provider":"github","pipeline":{"name":"CI",`+
		`"run":{"id":"21757549978",`+
		`"url":{"full":"https://github.com/acme/demo/actions/runs/21757549978"}},`+
		`"job":{"name":"test","id":"62781234567"},`+
		`"tasks":[{"index":0,"display_name":"Set up job"},`+
		`{"index":1,"id":"__run_2","name":"Test on ${{ matrix.os }}",`+
		`"display_name":"Test on ubuntu-24.04",`+
		`"code":{"file":{"path":".github/workflows/ci.yaml"},"line":{"number":36}},`+
		`"run":{"id":"62781234567/__run_2","result":"success",`+
		`"url":{"full":"https://github.com/acme/demo/actions/runs/1/job/62781234567#step:5:1"},`+
		`"step_numbers":{"main":5},"started_at":"2026-11-27T10:02:11Z",`+
		`"completed_at":"2026-11-27T10:03:40Z"}}]},`+
		`"worker":{"name":"GitHub Actions 5"}}}`, string(b))
}

func TestCICD_Event_MarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		cicd CICD
		want string
	}{
		{
			name: "task of an event, workflow fields only",
			cicd: CICD{
				Provider: CICDProviderGitHub,
				Pipeline: CICDPipeline{
					Task: &CICDTask{
						ID:   "__run",
						Name: "Build",
						Code: CICDCode{
							File: CICDCodeFile{Path: ".github/workflows/ci.yaml"},
							Line: CICDCodeLine{Number: 33},
						},
					},
				},
			},
			want: `{"provider":"github","pipeline":{"task":{"id":"__run",` +
				`"name":"Build","code":{"file":{"path":".github/workflows/ci.yaml"},` +
				`"line":{"number":33}}}}}`,
		},
		{
			name: "empty task omitted",
			cicd: CICD{
				Provider: CICDProviderGitHub,
				Pipeline: CICDPipeline{Name: "CI", Task: &CICDTask{}},
			},
			want: `{"provider":"github","pipeline":{"name":"CI"}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.cicd)
			assert.NoError(t, err)
			assert.Equal(t, tc.want, string(b))
		})
	}
}

func TestCICD_RoundTripAndClone(t *testing.T) {
	want := testCICD()
	b, err := json.Marshal(want)
	assert.NoError(t, err)

	var got CICD
	assert.NoError(t, json.Unmarshal(b, &got))
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("cicd mismatch (-want +got):\n%s", diff)
	}

	// The clone owns its tasks and their indexes.
	clone, ok := want.Clone().(CICD)
	assert.True(t, ok)
	clone.Pipeline.Tasks[1].Name = "changed"
	*clone.Pipeline.Tasks[1].Index = 9
	clone.Pipeline.AddTask(CICDTask{ID: "__run_3"})
	assert.Equal(t, "Test on ${{ matrix.os }}", want.Pipeline.Tasks[1].Name)
	assert.Equal(t, uint32(1), *want.Pipeline.Tasks[1].Index)
	assert.Equal(t, 2, len(want.Pipeline.Tasks))
}

func TestCICD_AddTask(t *testing.T) {
	var p CICDPipeline
	assert.Equal(t, uint32(0), p.AddTask(CICDTask{ID: "__run"}))
	assert.Equal(t, uint32(1), p.AddTask(CICDTask{ID: "__run_2"}))

	// A task's index is its position, so both lookups agree.
	for i, task := range p.Tasks {
		assert.Equal(t, uint32(i), *task.Index)
	}
}

func TestCICD_IsZero(t *testing.T) {
	assert.True(t, CICD{}.IsZero())
	assert.True(t, CICD{Pipeline: CICDPipeline{Task: &CICDTask{}}}.IsZero())
	assert.False(t, CICD{Provider: CICDProviderGitHub}.IsZero())
	assert.False(t, CICD{Worker: CICDWorker{Name: "r"}}.IsZero())
	assert.False(t, CICD{Pipeline: CICDPipeline{Job: CICDJob{ID: "1"}}}.IsZero())

	// The first task has index 0: it is still a task.
	zero := uint32(0)
	assert.False(t, CICDTask{Index: &zero}.IsZero())

	assert.True(t, Scenarios{}.IsZero())
	assert.False(t, Scenarios{CICD: CICD{Provider: CICDProviderGitHub}}.IsZero())

	b, err := json.Marshal(Scenarios{GitHub: ScenarioGitHub{Job: "build"}})
	assert.NoError(t, err)
	assert.NotContains(t, string(b), `"cicd"`)
}

// Both scenarios are set on one event, each through SetScenario.
func TestCICD_SetScenario(t *testing.T) {
	events := []OnGoing{
		NewOnGoingFileAccess(FileAccess{}),
		NewOnGoingExecution(Execution{}),
		NewOnGoingNetworkFlow(NetworkFlow{}),
		NewOnGoingNetworkPeer(NetworkPeer{}),
		NewOnGoingDropIP(DropIP{}),
		NewOnGoingProfile(Profile{}),
	}
	for _, on := range events {
		on.SetScenario(ScenarioGitHub{Job: "build"})
		on.SetScenario(CICD{Provider: CICDProviderGitHub})

		scenarios := on.Base().Scenarios
		assert.Equal(t, "build", scenarios.GitHub.Job, on.Kind())
		assert.Equal(t, CICDProviderGitHub, scenarios.CICD.Provider, on.Kind())
	}
}

func TestCICD_MarshalJSONMap(t *testing.T) {
	m, err := Scenarios{GitHub: ScenarioGitHub{Job: "build"}}.MarshalJSONMap()
	assert.NoError(t, err)
	_, ok := m["cicd"]
	assert.False(t, ok)

	m, err = Scenarios{CICD: testCICD()}.MarshalJSONMap()
	assert.NoError(t, err)
	cicd, ok := m["cicd"].(map[string]any)
	assert.True(t, ok)
	assert.Equal[any](t, "github", cicd["provider"])
}

// Fills every field of a value, strings with a character that is escaped.
func fillCICD(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("a\nb")
	case reflect.Uint32:
		v.SetUint(7)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillCICD(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			fillCICD(v.Index(i))
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Date(2026, 11, 27, 10, 2, 14, 5, time.UTC)))
			return
		}
		for i := range v.NumField() {
			fillCICD(v.Field(i))
		}
	}
}

// The map is the JSON key for key: a field added to a type and forgotten in
// its map, or not escaped there, fails here.
func TestCICD_MarshalJSONMap_MatchesJSON(t *testing.T) {
	var full CICD
	fillCICD(reflect.ValueOf(&full).Elem())

	tests := []struct {
		name string
		cicd CICD
	}{
		{name: "every field set", cicd: full},
		{name: "sample", cicd: testCICD()},
		{name: "provider only", cicd: CICD{Provider: CICDProviderGitHub}},
		{
			name: "empty task omitted, empty list entry kept",
			cicd: CICD{Pipeline: CICDPipeline{
				Name:  "CI",
				Task:  &CICDTask{},
				Tasks: []CICDTask{{}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := tt.cicd.MarshalJSONMap()
			assert.NoError(t, err)
			fromMap, err := json.Marshal(m)
			assert.NoError(t, err)
			fromStruct, err := json.Marshal(tt.cicd)
			assert.NoError(t, err)

			var got, want any
			assert.NoError(t, json.Unmarshal(fromMap, &got))
			assert.NoError(t, json.Unmarshal(fromStruct, &want))
			assert.Equal(t, "", cmp.Diff(want, got))
		})
	}

	m, err := CICD{}.MarshalJSONMap()
	assert.NoError(t, err)
	assert.Equal(t, 0, len(m))
}

// Values keep their Go type, as in the maps of the other scenarios.
func TestCICD_MarshalJSONMap_Types(t *testing.T) {
	started := time.Date(2026, 11, 27, 10, 2, 14, 0, time.UTC)
	c := CICD{Provider: CICDProviderGitHub}
	c.Pipeline.AddTask(CICDTask{ID: "__run"})
	c.Pipeline.AddTask(CICDTask{
		ID:   "__run\n2",
		Code: CICDCode{Line: CICDCodeLine{Number: 36}},
		Run: CICDTaskRun{
			StepNumbers: CICDStepNumbers{Main: 5},
			StartedAt:   started,
		},
	})

	m, err := c.MarshalJSONMap()
	assert.NoError(t, err)
	pipeline, ok := m["pipeline"].(map[string]any)
	assert.True(t, ok)
	tasks, ok := pipeline["tasks"].([]any)
	assert.True(t, ok)
	assert.Equal(t, 2, len(tasks))
	task, ok := tasks[1].(map[string]any)
	assert.True(t, ok)

	assert.Equal[any](t, uint32(1), task["index"])
	assert.Equal[any](t, `__run\n2`, task["id"])
	code, ok := task["code"].(map[string]any)
	assert.True(t, ok)
	assert.Equal[any](t, map[string]any{"number": uint32(36)}, code["line"])
	run, ok := task["run"].(map[string]any)
	assert.True(t, ok)
	assert.Equal[any](t, map[string]any{"main": uint32(5)}, run["step_numbers"])
	assert.Equal[any](t, started, run["started_at"])
	_, ok = run["completed_at"]
	assert.False(t, ok)

	// The map does not share the task index with the scenario.
	*c.Pipeline.Tasks[1].Index = 9
	assert.Equal[any](t, uint32(1), task["index"])
}

func testProcessCICD(index uint32, match string) *ProcessCICD {
	return &ProcessCICD{Pipeline: ProcessCICDPipeline{
		TaskIndex: &index,
		TaskMatch: match,
	}}
}

func TestProcessTree_Task_MarshalJSON(t *testing.T) {
	created := time.Date(2026, 11, 27, 10, 2, 14, 312845120, time.UTC)

	tests := []struct {
		name string
		tree ProcessTree
		want string
	}{
		{
			name: "unset omits keys",
			tree: ProcessTree{PID: 7, GitHubStep: "1. Build"},
			want: `{"pid":7,"github_step":"1. Build"}`,
		},
		{
			name: "empty task reference and container omitted",
			tree: ProcessTree{
				PID:       7,
				CICD:      &ProcessCICD{},
				Container: &ProcessContainer{},
			},
			want: `{"pid":7}`,
		},
		{
			name: "first task is emitted",
			tree: ProcessTree{PID: 7, CICD: testProcessCICD(0, "")},
			want: `{"pid":7,"cicd":{"pipeline":{"task_index":0}}}`,
		},
		{
			name: "task carried by the process",
			tree: ProcessTree{
				PID:          7,
				GitHubStep:   "1. Build",
				CICD:         testProcessCICD(6, ""),
				CreationTime: created,
				ExecTime:     created.Add(250 * time.Microsecond),
				Ancestry:     []string{"bash", "make"},
			},
			want: `{"pid":7,"github_step":"1. Build",` +
				`"cicd":{"pipeline":{"task_index":6}},` +
				`"creation_time":"2026-11-27T10:02:14.31284512Z",` +
				`"exec_time":"2026-11-27T10:02:14.31309512Z",` +
				`"ancestry":["bash","make"]}`,
		},
		{
			name: "task matched by container",
			tree: ProcessTree{
				PID:       9,
				CICD:      testProcessCICD(6, CICDTaskMatchContainerID),
				Container: &ProcessContainer{ID: "4f2a9c1d7e3b"},
			},
			want: `{"pid":9,"cicd":{"pipeline":{"task_index":6,` +
				`"task_match":"container_id"}},` +
				`"container":{"id":"4f2a9c1d7e3b"}}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.tree)
			assert.NoError(t, err)
			assert.Equal(t, tc.want, string(b))
		})
	}
}

func TestProcessTree_Task_RoundTripAndClone(t *testing.T) {
	want := ProcessTree{
		PID:          7,
		Process:      "redis-server",
		GitHubStep:   "<unknown>",
		CICD:         testProcessCICD(3, CICDTaskMatchContainerID),
		CreationTime: time.Date(2026, 11, 27, 10, 2, 14, 312845120, time.UTC),
		ExecTime:     time.Date(2026, 11, 27, 10, 2, 14, 313095120, time.UTC),
		Container:    &ProcessContainer{ID: "4f2a9c1d7e3b"},
		Ancestry:     []string{"containerd-shim", "redis-server"},
	}
	b, err := json.Marshal(want)
	assert.NoError(t, err)

	var got ProcessTree
	assert.NoError(t, json.Unmarshal(b, &got))
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("tree mismatch (-want +got):\n%s", diff)
	}

	// A payload without the fields still decodes.
	var old ProcessTree
	err = json.Unmarshal([]byte(`{"pid":7,"github_step":"1. Build"}`), &old)
	assert.NoError(t, err)
	assert.Equal(t, ProcessTree{PID: 7, GitHubStep: "1. Build"}, old)

	// The clone owns its task reference and its container.
	clone := want.Clone()
	*clone.CICD.Pipeline.TaskIndex = 9
	clone.Container.ID = "changed"
	assert.Equal(t, uint32(3), *want.CICD.Pipeline.TaskIndex)
	assert.Equal(t, "4f2a9c1d7e3b", want.Container.ID)

	assert.False(t, ProcessTree{CICD: testProcessCICD(0, "")}.IsZero())
	assert.False(t, ProcessTree{CreationTime: want.CreationTime}.IsZero())
	assert.False(t, ProcessTree{ExecTime: want.ExecTime}.IsZero())
	assert.False(t, ProcessTree{Container: &ProcessContainer{ID: "c"}}.IsZero())

	var none *ProcessCICD
	assert.True(t, none.IsZero())
	assert.Zero(t, none.Clone())
}

// The event process carries its exec time next to start and exit, and an
// event from before the field existed still decodes.
func TestProcess_ExecTime(t *testing.T) {
	start := time.Date(2026, 11, 27, 10, 2, 14, 312845120, time.UTC)
	want := Process{Pid: 7, Start: start, ExecTime: start.Add(250 * time.Microsecond)}

	b, err := json.Marshal(want)
	assert.NoError(t, err)
	assert.Contains(t, string(b), `"exec_time":"2026-11-27T10:02:14.31309512Z"`)

	var got Process
	assert.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, want.ExecTime, got.ExecTime)

	b, err = json.Marshal(Process{Pid: 7, Start: start})
	assert.NoError(t, err)
	assert.NotContains(t, string(b), `"exec_time"`)

	var old Process
	err = json.Unmarshal([]byte(`{"pid":7,"start":"2026-11-27T10:02:14Z"}`), &old)
	assert.NoError(t, err)
	assert.True(t, old.ExecTime.IsZero())
	assert.False(t, Process{ExecTime: start}.IsZero())
}

func TestProfile_Containers(t *testing.T) {
	index := uint32(5)
	full := "4f2a9c1d7e3b8a6f5d4c3b2a190817263544536271809a8b7c6d5e4f3a2b1c0d"
	want := Profile{Containers: []ProfileContainer{
		{
			ID:    full,
			Name:  "cache",
			Image: ProfileContainerImage{Name: "redis:7"},
			CICD: &ProfileContainerCICD{Pipeline: ProfileContainerCICDPipeline{
				TaskIndex: &index,
				TaskMatch: CICDContainerTaskMatchTime,
			}},
		},
		{ID: "9b1e5a0c2d48", CICD: &ProfileContainerCICD{}},
	}}
	assert.False(t, want.IsZero())

	b, err := json.Marshal(want)
	assert.NoError(t, err)
	assert.Equal(t, `{"containers":[{"id":"`+full+`","name":"cache",`+
		`"image":{"name":"redis:7"},"cicd":{"pipeline":{"task_index":5,`+
		`"task_match":"time"}}},{"id":"9b1e5a0c2d48"}]}`, string(b))

	var got Profile
	assert.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, 2, len(got.Containers))
	assert.Equal(t, full, got.Containers[0].ID)
	assert.Equal(t, uint32(5), *got.Containers[0].CICD.Pipeline.TaskIndex)
	assert.Zero(t, got.Containers[1].CICD)

	// A process tree finds its container by the first 12 characters.
	tree := ProcessTree{Container: &ProcessContainer{ID: full[:12]}}
	assert.True(t, strings.HasPrefix(got.Containers[0].ID, tree.Container.ID))

	// The clone owns its containers and their task references.
	clone := want.Clone()
	*clone.Containers[0].CICD.Pipeline.TaskIndex = 9
	clone.Containers[1].ID = "changed"
	assert.Equal(t, uint32(5), *want.Containers[0].CICD.Pipeline.TaskIndex)
	assert.Equal(t, "9b1e5a0c2d48", want.Containers[1].ID)

	// The list comes with the scenarios, ahead of the network and detections.
	b, err = json.Marshal(Profile{
		Containers:        want.Containers,
		ProfileDetections: []ProfileDetection{{ClassID: "x"}},
	})
	assert.NoError(t, err)
	assert.True(t, strings.Index(string(b), `"containers"`) <
		strings.Index(string(b), `"profile_detections"`))

	// A profile without containers has no key.
	b, err = json.Marshal(Profile{ProfileDetections: []ProfileDetection{{ClassID: "x"}}})
	assert.NoError(t, err)
	assert.False(t, strings.Contains(string(b), "containers"))
}

func TestCICD_JobCode(t *testing.T) {
	file := ".github/workflows/ci.yaml"
	c := CICD{Provider: CICDProviderGitHub}
	c.Pipeline.Workflow = CICDPipelineWorkflow{
		Name:     "CI",
		Revision: "35d6e0bf",
		Code:     CICDCode{File: CICDCodeFile{Path: file}},
	}
	c.Pipeline.Run.Revision = "77aa01c2"
	c.Pipeline.Run.Event = "pull_request"
	// A job that calls another workflow names it: the file of its tasks.
	c.Pipeline.Job = CICDJob{
		Name: "test",
		Workflow: CICDPipelineWorkflow{
			Repository: "acme/shared",
			Revision:   "9d59409a",
			Code:       CICDCode{File: CICDCodeFile{Path: "reusable.yaml"}},
		},
	}
	// A task in that file carries its line only, another one its file.
	c.Pipeline.AddTask(CICDTask{
		ID:   "__run",
		Code: CICDCode{Line: CICDCodeLine{Number: 33}},
	})
	c.Pipeline.AddTask(CICDTask{
		ID: "__run_2",
		Code: CICDCode{
			File: CICDCodeFile{Path: "other.yaml"},
			Line: CICDCodeLine{Number: 4},
		},
	})
	b, err := json.Marshal(c)
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":"github","pipeline":{`+
		`"workflow":{"name":"CI","revision":"35d6e0bf",`+
		`"code":{"file":{"path":"`+file+`"}}},"run":{"revision":"77aa01c2","event":"pull_request"},`+
		`"job":{"name":"test","workflow":{"repository":"acme/shared",`+
		`"revision":"9d59409a","code":{"file":{"path":"reusable.yaml"}}}},`+
		`"tasks":[{"index":0,"id":"__run","code":{"line":{"number":33}}},`+
		`{"index":1,"id":"__run_2","code":{"file":{"path":"other.yaml"},`+
		`"line":{"number":4}}}]}}`, string(b))

	var got CICD
	assert.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, file, got.Pipeline.Workflow.Code.File.Path)
	assert.Equal(t, "reusable.yaml", got.Pipeline.Job.Workflow.Code.File.Path)
	assert.Equal(t, "9d59409a", got.Pipeline.Job.Workflow.Revision)
	assert.Equal(t, "77aa01c2", got.Pipeline.Run.Revision)
	assert.Equal(t, "", got.Pipeline.Tasks[0].Code.File.Path)

	// The names and the paths come from the pipeline file: they are escaped.
	c.Pipeline.Workflow = CICDPipelineWorkflow{
		Name: "CI\nevil",
		Code: CICDCode{File: CICDCodeFile{Path: "a\nb.yaml"}},
	}
	c.Pipeline.Job = CICDJob{}
	c.Pipeline.Run = CICDPipelineRun{}
	c.Pipeline.Tasks = nil
	b, err = json.Marshal(c)
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":"github","pipeline":{"workflow":{`+
		`"name":"CI\\nevil","code":{"file":{"path":"a\\nb.yaml"}}}}}`, string(b))
	assert.False(t, CICD{Pipeline: CICDPipeline{
		Workflow: CICDPipelineWorkflow{Name: "CI"},
	}}.IsZero())
}

func TestCICD_VCS(t *testing.T) {
	c := CICD{
		Provider: CICDProviderGitHub,
		VCS: CICDVCS{
			Provider: CICDVCSProvider{Name: "github"},
			Owner:    CICDVCSOwner{Name: "acme"},
			Repository: CICDVCSRepository{
				Name: "demo",
				URL:  CICDURL{Full: "https://github.com/acme/demo"},
			},
			Ref: CICDVCSRef{Head: CICDVCSRefHead{
				Name: "main", Type: "branch", Revision: "35d6e0bf",
			}},
		},
	}
	b, err := json.Marshal(c)
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":"github","vcs":{"provider":{"name":"github"},`+
		`"owner":{"name":"acme"},"repository":{"name":"demo",`+
		`"url":{"full":"https://github.com/acme/demo"}},`+
		`"ref":{"head":{"name":"main","type":"branch","revision":"35d6e0bf"}}}}`,
		string(b))

	// A pull request: its branch, the branch it targets, and its number. The
	// branch is named by its author.
	c.VCS.Ref.Head.Name = "fix\x1b[0m"
	c.VCS.Ref.Base = CICDVCSRefBase{Name: "main", Revision: "1f2e3d4c"}
	c.VCS.Change.ID = "1075"
	b, err = json.Marshal(c.VCS)
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":{"name":"github"},"owner":{"name":"acme"},`+
		`"repository":{"name":"demo","url":{"full":"https://github.com/acme/demo"}},`+
		`"ref":{"head":{"name":"fix\\x1b[0m","type":"branch","revision":"35d6e0bf"},`+
		`"base":{"name":"main","revision":"1f2e3d4c"}},"change":{"id":"1075"}}`,
		string(b))

	var got CICDVCS
	assert.NoError(t, json.Unmarshal(b, &got))
	assert.Equal(t, "1075", got.Change.ID)
	assert.Equal(t, "main", got.Ref.Base.Name)

	assert.False(t, CICD{VCS: CICDVCS{Change: CICDVCSChange{ID: "1"}}}.IsZero())
	b, err = json.Marshal(CICD{Provider: CICDProviderGitHub})
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":"github"}`, string(b))
}

// An empty value encodes as null, as the other types of the package do.
func TestCICD_MarshalJSON_ZeroIsNull(t *testing.T) {
	tests := []struct {
		name  string
		value any
	}{
		{name: "cicd", value: CICD{}},
		{name: "vcs", value: CICDVCS{}},
		{name: "pipeline", value: CICDPipeline{}},
		{name: "pipeline with an empty task", value: CICDPipeline{Task: &CICDTask{}}},
		{name: "task", value: CICDTask{}},
		{name: "worker", value: CICDWorker{}},
		{name: "process container", value: ProcessContainer{}},
		{name: "profile container", value: ProfileContainer{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := json.Marshal(tt.value)
			assert.NoError(t, err)
			assert.Equal(t, "null", string(b))
		})
	}

	// Inside an event or a profile an empty value has no key at all.
	b, err := json.Marshal(CICD{Provider: CICDProviderGitHub})
	assert.NoError(t, err)
	assert.Equal(t, `{"provider":"github"}`, string(b))

	// A null decodes back to the empty value.
	var c CICD
	assert.NoError(t, json.Unmarshal([]byte("null"), &c))
	assert.True(t, c.IsZero())
}
