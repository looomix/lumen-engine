package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

/*
plan_test.go 是纯逻辑测试：不需要网络、不需要 cgo，任何平台都能跑。
它守住两件容易改坏的事：
  1. 拨号顺序（上次成功的入口必须排最前，且不允许重复项）
  2. mode 只会启用对应的协议族
*/

func labels(plan []attempt) []string {
	out := make([]string, 0, len(plan))
	for _, a := range plan {
		out = append(out, a.label())
	}
	return out
}

func TestBuildPlanAutoOrder(t *testing.T) {
	plan := buildPlan("auto", "", "")
	got := strings.Join(labels(plan), ",")
	want := "h3 162.159.198.1:443,h3 162.159.198.2:443,h2 162.159.198.2:443"
	if got != want {
		t.Fatalf("auto 顺序不对\n got: %s\nwant: %s", got, want)
	}
}

func TestBuildPlanLastGoodFirst(t *testing.T) {
	plan := buildPlan("auto", "", "162.159.198.2")
	if l := plan[0].label(); l != "h3 162.159.198.2:443" {
		t.Fatalf("上次成功的入口没有排最前: %s", l)
	}
	// lastGood 同时是 H2 的入口，H2 也不能重复出现
	seen := map[string]int{}
	for _, l := range labels(plan) {
		seen[l]++
		if seen[l] > 1 {
			t.Fatalf("计划里出现重复入口: %s", l)
		}
	}
	// 198.2 被提到最前之后，H3 池里就不该再出现它第二次
	if seen["h3 162.159.198.2:443"] != 1 {
		t.Fatalf("h3 198.2 出现 %d 次", seen["h3 162.159.198.2:443"])
	}
}

func TestBuildPlanH3Only(t *testing.T) {
	for _, a := range buildPlan("h3", "", "") {
		if a.useH2 {
			t.Fatalf("mode=h3 却包含 H2 候选")
		}
	}
}

func TestBuildPlanH2Only(t *testing.T) {
	plan := buildPlan("h2", "", "")
	if len(plan) != 1 || !plan[0].useH2 {
		t.Fatalf("mode=h2 应只有一条 H2 候选，实际: %v", labels(plan))
	}
}

func TestBuildPlanRejectsGarbage(t *testing.T) {
	plan := buildPlan("auto", "not-an-ip", "also-bad")
	for _, a := range plan {
		if a.addr == nil {
			t.Fatalf("非法入口被放进了计划")
		}
	}
	if len(plan) != 3 {
		t.Fatalf("非法 override 应被忽略，实际计划 %v", labels(plan))
	}
}

func TestStatusJSONShape(t *testing.T) {
	setPhase(phaseConnected, "h3 162.159.198.1:443")
	var s struct {
		Phase string `json:"phase"`
		Code  int    `json:"code"`
		Info  string `json:"info"`
	}
	if err := json.Unmarshal([]byte(Status()), &s); err != nil {
		t.Fatalf("状态不是合法 JSON: %v (%s)", err, Status())
	}
	if s.Phase != "connected" || s.Code != int(phaseConnected) || s.Info != "h3 162.159.198.1:443" {
		t.Fatalf("状态字段不对: %+v", s)
	}
	setPhase(phaseIdle, "")
}
