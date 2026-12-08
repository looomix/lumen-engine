package engine

import (
	"encoding/json"
	"testing"
)

/*
plan_test.go 是纯逻辑测试：不需要网络、不需要 cgo，任何平台都能跑。
它守住四件容易改坏的事：
  1. 拨号顺序（用户指定 / 上次成功 / 测速结果 必须排在最前，且不允许重复项）
  2. mode 只会启用对应的协议族
  3. 端口池与入口池确实被展开（不是又缩回 1 个 443）
  4. 连续失败的入口被挪到队尾
*/

func labels(plan []attempt) []string {
	out := make([]string, 0, len(plan))
	for _, a := range plan {
		out = append(out, a.label())
	}
	return out
}

func TestBuildPlanPoolsExpanded(t *testing.T) {
	plan := buildPlan("auto", "", "", "", nil)
	if len(plan) < 10 {
		t.Fatalf("入口池没有展开，只有 %d 个候选: %v", len(plan), labels(plan))
	}
	ports := map[int]bool{}
	for _, a := range plan {
		if a.useH2 {
			continue
		}
		ports[a.port] = true
	}
	if len(ports) < 3 {
		t.Fatalf("H3 端口池太窄，只有 %v", ports)
	}
	if plan[0].useH2 || plan[0].ip != "162.159.198.2" {
		t.Fatalf("首选入口应是 198.2 的 H3，实际 %s", plan[0].label())
	}
}

func TestBuildPlanLastGoodFirst(t *testing.T) {
	plan := buildPlan("auto", "", "162.159.198.1:1701", "", nil)
	if l := plan[0].label(); l != "h3 162.159.198.1:1701" {
		t.Fatalf("上次成功的入口没有排最前: %s", l)
	}
	seen := map[string]int{}
	for _, l := range labels(plan) {
		seen[l]++
		if seen[l] > 1 {
			t.Fatalf("计划里出现重复入口: %s", l)
		}
	}
}

func TestBuildPlanOverrideFirst(t *testing.T) {
	plan := buildPlan("auto", "162.159.199.2:8095", "162.159.198.2:443", "", nil)
	if l := plan[0].label(); l != "h3 162.159.199.2:8095" {
		t.Fatalf("override 没有排最前: %s", l)
	}
}

func TestBuildPlanUsesRank(t *testing.T) {
	rank := "h2|162.159.199.2|8443|90\nh3|162.159.198.1|4500|120"
	plan := buildPlan("auto", "", "", rank, nil)
	// 第一条 H2 必须是测速里最快的那条
	for _, a := range plan {
		if a.useH2 {
			if a.ip != "162.159.199.2" || a.port != 8443 {
				t.Fatalf("H2 没有按测速排序，第一条是 %s", a.label())
			}
			break
		}
	}
	// H3 排序结果应排在默认池前面
	idxRanked, idxDefault := -1, -1
	for i, a := range plan {
		if !a.useH2 && a.ip == "162.159.198.1" && a.port == 4500 && idxRanked < 0 {
			idxRanked = i
		}
		if !a.useH2 && a.ip == "162.159.198.1" && a.port == 443 && idxDefault < 0 {
			idxDefault = i
		}
	}
	if idxRanked < 0 || idxDefault < 0 || idxRanked > idxDefault {
		t.Fatalf("测速结果没有排在默认池前: ranked=%d default=%d", idxRanked, idxDefault)
	}
}

func TestBuildPlanStrikesGoLast(t *testing.T) {
	strikes := map[string]int{"h3|162.159.198.2|443": 2}
	plan := buildPlan("auto", "", "", "", strikes)
	if plan[len(plan)-1].cacheKey() != "h3|162.159.198.2|443" {
		t.Fatalf("被拉黑的入口没有挪到队尾: %v", labels(plan))
	}
}

func TestBuildPlanH3Only(t *testing.T) {
	for _, a := range buildPlan("h3", "", "", "", nil) {
		if a.useH2 {
			t.Fatalf("mode=h3 却包含 H2 候选")
		}
	}
}

func TestBuildPlanH2Only(t *testing.T) {
	plan := buildPlan("h2", "", "", "", nil)
	if len(plan) < 4 || !plan[0].useH2 {
		t.Fatalf("mode=h2 应有多条 H2 候选，实际: %v", labels(plan))
	}
	for _, a := range plan {
		if !a.useH2 {
			t.Fatalf("mode=h2 却包含 H3 候选: %s", a.label())
		}
	}
}

func TestBuildPlanRejectsGarbage(t *testing.T) {
	plan := buildPlan("auto", "not-an-ip", "also-bad", "garbage-rank", nil)
	for _, a := range plan {
		if a.addr() == nil {
			t.Fatalf("非法入口被放进了计划")
		}
	}
	if len(plan) == 0 {
		t.Fatalf("非法 override 应被忽略，而不是清空计划")
	}
}

func TestParseEndpoint(t *testing.T) {
	cases := []struct {
		raw  string
		ip   string
		port int
		ok   bool
	}{
		{"162.159.198.1", "162.159.198.1", 443, true},
		{"162.159.199.2:8095", "162.159.199.2", 8095, true},
		{"2606:4700:103::1:443", "", 0, false},
		{"[2606:4700:103::1]:443", "2606:4700:103::1", 443, true},
		{"", "", 0, false},
	}
	for _, c := range cases {
		ip, port, ok := parseEndpoint(c.raw)
		if ok != c.ok || ip != c.ip || port != c.port {
			t.Fatalf("parseEndpoint(%q) = %q,%d,%v", c.raw, ip, port, ok)
		}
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

func TestParseRankText(t *testing.T) {
	list := parseRank("h3|1.2.3.4|443|88\nh2|5.6.7.8|8443|120")
	if len(list) != 2 || list[0].Ms != 88 || list[1].Proto != "h2" {
		t.Fatalf("rank 文本解析失败: %+v", list)
	}
	if got := parseRank("[{\"proto\":\"h3\",\"ip\":\"1.1.1.1\",\"port\":443,\"ms\":10}]"); len(got) != 1 {
		t.Fatalf("rank JSON 解析失败: %+v", got)
	}
}

