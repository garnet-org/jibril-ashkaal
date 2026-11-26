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
		ProcessContainerImage{}, ProcessCICD{}, ProcessCICDPipeline{},
	}
	// A preferred and a fallback source of one attribute.
	shared := map[string]bool{"cicd.pipeline.task.name": true}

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

func testProcessCICD(index uint32, match, containerMatch string) *ProcessCICD {
	return &ProcessCICD{Pipeline: ProcessCICDPipeline{
		TaskIndex:            &index,
		TaskMatch:            match,
		TaskMatchContainerBy: containerMatch,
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
			tree: ProcessTree{PID: 7, CICD: testProcessCICD(0, "", "")},
			want: `{"pid":7,"cicd":{"pipeline":{"task_index":0}}}`,
		},
		{
			name: "task carried by the process",
			tree: ProcessTree{
				PID:          7,
				GitHubStep:   "1. Build",
				CICD:         testProcessCICD(6, "", ""),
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
				PID: 9,
				CICD: testProcessCICD(6,
					CICDTaskMatchContainerID, CICDMatchContainerByTime),
				Container: &ProcessContainer{
					ID:    "4f2a9c1d7e3b",
					Name:  "cache",
					Image: ProcessContainerImage{Name: "redis:7"},
				},
			},
			want: `{"pid":9,"cicd":{"pipeline":{"task_index":6,` +
				`"task_match":"container_id","task_match_container_by":"time"}},` +
				`"container":{"id":"4f2a9c1d7e3b","name":"cache",` +
				`"image":{"name":"redis:7"}}}`,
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
		PID:        7,
		Process:    "redis-server",
		GitHubStep: "<unknown>",
		CICD: testProcessCICD(3,
			CICDTaskMatchContainerID, CICDMatchContainerByID),
		CreationTime: time.Date(2026, 11, 27, 10, 2, 14, 312845120, time.UTC),
		ExecTime:     time.Date(2026, 11, 27, 10, 2, 14, 313095120, time.UTC),
		Container: &ProcessContainer{
			Name:  "cache",
			Image: ProcessContainerImage{Name: "redis:7"},
		},
		Ancestry: []string{"containerd-shim", "redis-server"},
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
	clone.Container.Name = "changed"
	assert.Equal(t, uint32(3), *want.CICD.Pipeline.TaskIndex)
	assert.Equal(t, "cache", want.Container.Name)

	assert.False(t, ProcessTree{CICD: testProcessCICD(0, "", "")}.IsZero())
	assert.False(t, ProcessTree{CreationTime: want.CreationTime}.IsZero())
	assert.False(t, ProcessTree{ExecTime: want.ExecTime}.IsZero())
	assert.False(t, ProcessTree{Container: &ProcessContainer{Name: "c"}}.IsZero())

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
