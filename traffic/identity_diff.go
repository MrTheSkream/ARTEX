package traffic

// diff_identity: deterministic authorization comparison of two recorded
// exchanges. Ported from FailSafe ARTEX (failsafe-security/artex, PR #21,
// AGPL-3.0) and adapted to this tree: responses stored with a Content-Encoding
// are compared on their decoded body (as traffic_get shows them), and an
// exchange changed by a rewrite rule is flagged in the notes.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/replay"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// DiffIdentityDescription is the agent-facing description of diff_identity.
const DiffIdentityDescription = "Compare two ALREADY-RECORDED exchanges for the same endpoint captured under different identities " +
	"(baseline vs comparison) and classify the authorization outcome deterministically: shared, candidate_bola, " +
	"enforced, session_expired, not_comparable or inconclusive. Read-only: it never sends a new request, so it " +
	"cannot mutate target state. Use traffic_search to find both IDs. Request credentials, cookies and response " +
	"headers are never included in the result."

// identityExchange loads one recorded exchange in the form replay compares.
// The response body is the decoded one when the stored body carries a
// Content-Encoding, so two identical compressed answers compare as identical
// content rather than as opaque bytes.
func (t *Traffic) identityExchange(id string) (replay.Exchange, error) {
	req, resp, err := t.Get(id)
	if err != nil {
		return replay.Exchange{}, err
	}
	if respHead, dec, ok := t.decodedResponse(id); ok {
		resp = respHead + "\n" + string(dec)
	}
	return replay.ParseRaw(id, req, resp)
}

func (t *Traffic) diffIdentityTool(allow func(context.Context, json.RawMessage, permission.Context) permission.Decision, ro func(json.RawMessage) bool) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "diff_identity",
		Description: DiffIdentityDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_id":   map[string]any{"type": "string", "description": "traffic ID recorded under the baseline (original) identity"},
				"comparison_id": map[string]any{"type": "string", "description": "traffic ID recorded under the other identity"},
				"note":          map[string]any{"type": "string", "description": "optional analyst note describing the two identities or the suspected object"},
			},
			"required": []any{"baseline_id", "comparison_id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				BaselineID   string `json:"baseline_id"`
				ComparisonID string `json:"comparison_id"`
				Note         string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			a.BaselineID = strings.TrimSpace(a.BaselineID)
			a.ComparisonID = strings.TrimSpace(a.ComparisonID)
			if a.BaselineID == "" || a.ComparisonID == "" {
				return actool.Errorf("baseline_id and comparison_id are required"), nil
			}
			if a.BaselineID == a.ComparisonID {
				return actool.Errorf("baseline_id and comparison_id must be different exchanges"), nil
			}
			baseline, err := t.identityExchange(a.BaselineID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("read baseline exchange: %v", err)), nil
			}
			comparison, err := t.identityExchange(a.ComparisonID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("read comparison exchange: %v", err)), nil
			}
			result := replay.Compare(baseline, comparison)
			for _, side := range []struct{ label, id string }{{"baseline", a.BaselineID}, {"comparison", a.ComparisonID}} {
				if rewritten, ruleIDs, err := t.RewriteInfo(side.id); err == nil && rewritten {
					result.Notes = append(result.Notes, fmt.Sprintf("%s exchange was changed in the proxy by rewrite rules %v; compared as the target sent it", side.label, ruleIDs))
				}
			}
			if note := strings.TrimSpace(a.Note); note != "" {
				result.Notes = append(result.Notes, "analyst note: "+note)
			}
			b, err := json.Marshal(result)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("encode result: %v", err)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}
