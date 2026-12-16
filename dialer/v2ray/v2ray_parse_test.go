package v2ray

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseVmessURLFuzzyFieldsAndRoundTrip(t *testing.T) {
	tests := []struct {
		name              string
		payload           string
		wantAllowInsecure bool
		wantErr           bool
	}{
		{
			name:              "standard_bool_true",
			payload:           `{"v":"2","ps":"hk","add":"1.2.3.4","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","host":"a.example.com","path":"/ws","tls":"tls","allowInsecure":true}`,
			wantAllowInsecure: true,
		},
		{
			name:              "numeric_port_aid_v_and_bool_int_1",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":1}`,
			wantAllowInsecure: true,
		},
		{
			name:              "bool_int_0",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":0}`,
			wantAllowInsecure: false,
		},
		{
			name:              "bool_str_1",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":"1"}`,
			wantAllowInsecure: true,
		},
		{
			name:              "bool_str_true",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":"true"}`,
			wantAllowInsecure: true,
		},
		{
			name:              "bool_str_false",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":"false"}`,
			wantAllowInsecure: false,
		},
		{
			name:              "bool_str_empty",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":""}`,
			wantAllowInsecure: false,
		},
		{
			name:              "bool_null",
			payload:           `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":null}`,
			wantAllowInsecure: false,
		},
		{
			name:    "bool_invalid_object",
			payload: `{"v":2,"ps":"hk","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"net":"ws","allowInsecure":{}}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(tc.payload))
			info, err := ParseVmessURL(link)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseVmessURL() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseVmessURL() error = %v", err)
			}
			if info.AllowInsecure != tc.wantAllowInsecure {
				t.Fatalf("AllowInsecure = %v, want %v", info.AllowInsecure, tc.wantAllowInsecure)
			}
			if info.Port != "443" || info.Aid != "0" || info.V != "2" {
				t.Fatalf("unexpected decoded fields: port=%q aid=%q v=%q", info.Port, info.Aid, info.V)
			}

			exported := info.ExportToURL()
			if !strings.HasPrefix(exported, "vmess://") {
				t.Fatalf("ExportToURL() = %q, want vmess:// prefix", exported)
			}
			reparsed, err := ParseVmessURL(exported)
			if err != nil {
				t.Fatalf("reparse ExportToURL(): %v", err)
			}
			if reparsed.AllowInsecure != tc.wantAllowInsecure || reparsed.Add != "1.2.3.4" || reparsed.Port != "443" {
				t.Fatalf("round-trip mismatch: got %+v", reparsed)
			}
		})
	}
}

func TestParseVmessURLLegacyObfsParam(t *testing.T) {
	base := "vmess://" + base64.StdEncoding.EncodeToString([]byte("auto:11111111-1111-1111-1111-111111111111@1.2.3.4:443"))

	wsLink := base + `?obfs=websocket&obfsParam=%7B%22host%22%3A%22cdn.example.com%22%7D&path=%2Fws&tls=1`
	wsInfo, err := ParseVmessURL(wsLink)
	if err != nil {
		t.Fatalf("ParseVmessURL(ws): %v", err)
	}
	if wsInfo.Net != "ws" || wsInfo.Host != "cdn.example.com" || wsInfo.Path != "/ws" || wsInfo.TLS != "tls" {
		t.Fatalf("unexpected ws info: %+v", wsInfo)
	}

	kcpLink := base + `?obfs=mkcp&obfsParam=%7B%22seed%22%3A%22kcp-seed-42%22%7D`
	kcpInfo, err := ParseVmessURL(kcpLink)
	if err != nil {
		t.Fatalf("ParseVmessURL(mkcp): %v", err)
	}
	if kcpInfo.Path != "kcp-seed-42" || kcpInfo.Host != "" {
		t.Fatalf("unexpected mkcp info: %+v", kcpInfo)
	}

	// Non-JSON obfsParam must not fail parsing and leaves Host empty (matching jsoniter.Get behavior).
	plainLink := base + `?obfs=websocket&obfsParam=cdn.example.com&path=%2Fws`
	plainInfo, err := ParseVmessURL(plainLink)
	if err != nil {
		t.Fatalf("ParseVmessURL(plain obfsParam): %v", err)
	}
	if plainInfo.Host != "" {
		t.Fatalf("plain obfsParam Host = %q, want empty", plainInfo.Host)
	}

	// Direct json.Unmarshal into V2Ray preserves standard behavior.
	var direct V2Ray
	if err := json.Unmarshal([]byte(`{"add":"1.2.3.4","port":8443,"allowInsecure":"1"}`), &direct); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if direct.Port != "8443" || !direct.AllowInsecure {
		t.Fatalf("unexpected direct unmarshal: %+v", direct)
	}
}
