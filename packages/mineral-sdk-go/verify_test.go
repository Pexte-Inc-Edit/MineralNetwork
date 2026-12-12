package mineral

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

var fixtureTime = time.Date(2026, 12, 12, 0, 30, 0, 0, time.UTC)

type testVector struct {
	RootPublicKey string          `json:"rootPublicKey"`
	NetworkID     string          `json:"networkId"`
	Content       string          `json:"content"`
	Record        json.RawMessage `json:"record"`
	Next          json.RawMessage `json:"next"`
	Lease         json.RawMessage `json:"lease"`
}

func readFixture(t *testing.T) testVector {
	t.Helper()
	data, err := os.ReadFile("testdata/node-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture testVector
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestNodeSignaturesVerifyInGo(t *testing.T) {
	f := readFixture(t)
	record, err := VerifySiteRecord(f.Record, f.RootPublicKey, f.NetworkID, fixtureTime)
	if err != nil || record.Manifest.EntryPoint != "資料/ページ.html" {
		t.Fatalf("JavaScript-signed manifest: %v, %v", record, err)
	}
	lease, err := VerifyNodeLease(f.Lease, f.RootPublicKey, f.NetworkID, fixtureTime)
	if err != nil || lease.IPv6 == nil || *lease.IPv6 != "fd42:f1bf:3c10:1::2" {
		t.Fatalf("JavaScript-signed lease: %v, %v", lease, err)
	}
	if _, err := VerifySiteRecord(f.Record, f.RootPublicKey, "other", fixtureTime); err == nil {
		t.Fatal("accepted site from a different network")
	}
	if _, err := VerifyNodeLease(f.Lease, f.RootPublicKey, f.NetworkID, fixtureTime.Add(time.Hour)); err == nil {
		t.Fatal("accepted expired lease")
	}
	tampered := bytes.Replace(f.Record, []byte("ページ.html"), []byte("侵入.html"), 1)
	if _, err := VerifySiteRecord(tampered, f.RootPublicKey, f.NetworkID, fixtureTime); err == nil {
		t.Fatal("accepted modified site manifest")
	}
}

func TestCanonicalInputChecks(t *testing.T) {
	for _, snippet := range []string{
		`{"x":1,"\u0078":2}`,
		`{"x":"\ud800"}`,
		`{"x":"\udc00"}`,
		`{"x":1}{}`,
	} {
		if _, err := parseObject([]byte(snippet)); err == nil {
			t.Errorf("accepted invalid protocol JSON %s", snippet)
		}
	}
	value, err := parseObject([]byte(`{"\uffff":1,"\udbff\udfff":"<>","a":"\\uFFFF"}`))
	if err != nil {
		t.Fatal(err)
	}
	const expected = `{"a":"\\uFFFF","􏿿":"<>","￿":1}`
	result, err := canonicalizeV1(value)
	if err != nil || string(result) != expected {
		t.Fatalf("unexpected canonical result: %s (%v)", result, err)
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (t testTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return t(request)
}

func TestConfiguredClientVerificationAndRollback(t *testing.T) {
	f := readFixture(t)
	client, err := NewClient(Config{
		Origin: "https://pexte.example", RootPublicKey: f.RootPublicKey, NetworkID: f.NetworkID,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return fixtureTime }
	resolved := f.Record
	status := http.StatusOK
	blob := f.Content
	client.http.Transport = testTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "pexte.example" {
			t.Fatalf("contacted unconfigured host %s", request.URL.Host)
		}
		var response []byte
		switch {
		case strings.HasPrefix(request.URL.Path, "/v1/blobs/"):
			response = []byte(blob)
		case request.URL.Path == "/v1/server/lease":
			response = f.Lease
		default:
			response = resolved
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(response)),
			ContentLength: int64(len(response)), Header: http.Header{"Location": {"https://elsewhere.example"}}}, nil
	})
	ctx := context.Background()
	const address = "docs.hello.mineral"
	record, err := client.Resolve(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ServerLease(ctx); err != nil {
		t.Fatal(err)
	}
	if data, err := client.Blob(ctx, record.Manifest.Files[0]); err != nil || string(data) != f.Content {
		t.Fatalf("asset mismatch: %s (%v)", data, err)
	}
	blob = strings.Repeat("?", len(blob))
	if _, err := client.Blob(ctx, record.Manifest.Files[0]); err == nil {
		t.Fatal("accepted corrupted blob")
	}
	resolved = f.Next
	if _, err := client.Resolve(ctx, address); err != nil {
		t.Fatal(err)
	}
	resolved = f.Record
	if _, err := client.Resolve(ctx, address); err == nil || !strings.Contains(err.Error(), "roll back") {
		t.Errorf("expected rollback rejection, got %v", err)
	}
	status = http.StatusFound
	_, err = client.Resolve(ctx, address)
	var api *APIError
	if !errors.As(err, &api) || api.Status != http.StatusFound {
		t.Errorf("expected refusal to redirect, got %v", err)
	}
}
