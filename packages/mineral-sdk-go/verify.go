// Package mineral reads and verifies MineralNetwork v1 protocol records.
package mineral

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	MaxAssetSize = 16 * 1024 * 1024
	maxRecord    = 1024 * 1024
	dateLayout   = "2006-01-02T15:04:05.000Z"
)

var (
	hashPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	networkPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	labelPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	mimePattern    = regexp.MustCompile(`(?i)^[a-z0-9!#&^_.+-]+/[a-z0-9!#&^_.+-]+(; charset=[a-z0-9_-]+)?$`)
)

type Asset struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	MIMEType string `json:"mimeType"`
	Hash     string `json:"hash"`
}

type Manifest struct {
	ProtocolVersion  int     `json:"protocolVersion"`
	NetworkID        string  `json:"networkId"`
	SiteID           string  `json:"siteId"`
	Address          string  `json:"address"`
	OwnerID          string  `json:"ownerId"`
	OwnerPublicKey   string  `json:"ownerPublicKey"`
	Version          int64   `json:"version"`
	PreviousRootHash *string `json:"previousRootHash"`
	EntryPoint       string  `json:"entryPoint"`
	Files            []Asset `json:"files"`
	Redistribution   bool    `json:"redistribution"`
	License          string  `json:"license"`
	CreatedAt        string  `json:"createdAt"`
}

type SiteRecord struct {
	Manifest       Manifest `json:"manifest"`
	OwnerSignature string   `json:"ownerSignature"`
	RootHash       string   `json:"rootHash"`
	IssuedAt       string   `json:"issuedAt"`
	ExpiresAt      string   `json:"expiresAt"`
	Unpublished    bool     `json:"unpublished,omitempty"`
	Signature      string   `json:"signature"`
}

type NodeLease struct {
	ProtocolVersion    int     `json:"protocolVersion"`
	NetworkID          string  `json:"networkId"`
	NodeID             string  `json:"nodeId"`
	PublicKey          string  `json:"publicKey"`
	WireGuardPublicKey *string `json:"wireguardPublicKey"`
	Endpoint           *string `json:"endpoint"`
	VPNEndpoint        *string `json:"vpnEndpoint"`
	IPv4               *string `json:"ipv4"`
	IPv6               *string `json:"ipv6"`
	Tier               int     `json:"tier"`
	Status             string  `json:"status"`
	IssuedAt           string  `json:"issuedAt"`
	ExpiresAt          string  `json:"expiresAt"`
	Signature          string  `json:"signature"`
}

func digestHex(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func decodeKey(encoded string) (ed25519.PublicKey, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encoded {
		return nil, errors.New("expected a canonical Ed25519 public key")
	}
	return ed25519.PublicKey(key), nil
}

func verifySignature(key ed25519.PublicKey, payload map[string]any, encoded string) error {
	signature, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != encoded {
		return errors.New("invalid Ed25519 signature encoding")
	}
	message, err := canonicalizeV1(payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, message, signature) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

func expectFields(fields map[string]any, names ...string) error {
	if len(fields) != len(names) {
		return errors.New("missing or unknown protocol fields")
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("missing protocol field %s", name)
		}
	}
	return nil
}

func validAddress(address string) bool {
	if len(address) > 253 {
		return false
	}
	labels := strings.Split(address, ".")
	if len(labels) < 2 || (labels[len(labels)-1] != "mineral" && labels[len(labels)-1] != "pexte") {
		return false
	}
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func validAssetPath(path string) bool {
	if path == "" || len(utf16.Encode([]rune(path))) > 1024 || strings.ContainsAny(path, "\\%?:#") {
		return false
	}
	for _, character := range path {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func timestamp(text string) (time.Time, error) {
	parsed, err := time.Parse(dateLayout, text)
	if err != nil || parsed.Format(dateLayout) != text {
		return time.Time{}, errors.New("invalid protocol timestamp")
	}
	return parsed, nil
}

func validWindow(issued, expires string, now time.Time, maxAge time.Duration) error {
	start, err := timestamp(issued)
	if err != nil {
		return err
	}
	end, err := timestamp(expires)
	if err != nil {
		return err
	}
	if !end.After(start) || !end.After(now) || start.After(now.Add(5*time.Minute)) || end.Sub(start) > maxAge {
		return errors.New("signed record outside its validity window")
	}
	return nil
}

func validateManifest(raw map[string]any, manifest Manifest, networkID string) (ed25519.PublicKey, error) {
	err := expectFields(raw, "protocolVersion", "networkId", "siteId", "address", "ownerId",
		"ownerPublicKey", "version", "previousRootHash", "entryPoint", "files", "redistribution", "license", "createdAt")
	if err != nil {
		return nil, err
	}
	if manifest.ProtocolVersion != 1 || manifest.NetworkID != networkID || !networkPattern.MatchString(networkID) ||
		!validAddress(manifest.Address) || manifest.Version < 1 || manifest.Version > maxSafeInteger {
		return nil, errors.New("invalid manifest identity or version")
	}
	if (manifest.Version == 1 && manifest.PreviousRootHash != nil) ||
		(manifest.Version > 1 && (manifest.PreviousRootHash == nil || !hashPattern.MatchString(*manifest.PreviousRootHash))) {
		return nil, errors.New("invalid previous root hash")
	}
	if _, ok := raw["redistribution"].(bool); !ok || manifest.License == "" ||
		len(utf16.Encode([]rune(manifest.License))) > 512 {
		return nil, errors.New("invalid publication metadata")
	}
	if _, err := timestamp(manifest.CreatedAt); err != nil {
		return nil, err
	}
	ownerKey, err := decodeKey(manifest.OwnerPublicKey)
	if err != nil || digestHex(ownerKey) != manifest.OwnerID {
		return nil, errors.New("owner ID does not match public key")
	}
	siteIDInput, err := canonicalizeV1(map[string]any{
		"address": manifest.Address, "networkId": manifest.NetworkID, "purpose": "site-id",
	})
	if err != nil || digestHex(siteIDInput) != manifest.SiteID {
		return nil, errors.New("site ID does not match its address and network")
	}
	files, ok := raw["files"].([]any)
	if !ok || len(files) == 0 || len(files) > 512 || len(files) != len(manifest.Files) {
		return nil, errors.New("invalid manifest file count")
	}
	paths := make(map[string]bool, len(files))
	var total int64
	for index, file := range manifest.Files {
		fields, ok := files[index].(map[string]any)
		if !ok || expectFields(fields, "path", "size", "mimeType", "hash") != nil {
			return nil, errors.New("invalid asset fields")
		}
		_, isNumber := fields["size"].(json.Number)
		if !isNumber || file.Size < 0 || file.Size > MaxAssetSize || len(file.MIMEType) > 127 ||
			!mimePattern.MatchString(file.MIMEType) || !hashPattern.MatchString(file.Hash) ||
			!validAssetPath(file.Path) || paths[file.Path] {
			return nil, errors.New("invalid or duplicate asset")
		}
		paths[file.Path] = true
		total += file.Size
	}
	if !paths[manifest.EntryPoint] || total > 64*1024*1024 {
		return nil, errors.New("missing entry point or site exceeds its size limit")
	}
	return ownerKey, nil
}

// VerifySiteRecord validates the authority and owner signatures, validity
// window, identifiers and manifest hash of a MineralNetwork v1 site record.
func VerifySiteRecord(data []byte, rootKey, networkID string, now time.Time) (SiteRecord, error) {
	var record SiteRecord
	if len(data) > maxRecord {
		return record, errors.New("site record exceeds size limit")
	}
	raw, err := parseObject(data)
	if err != nil {
		return record, err
	}
	names := []string{"manifest", "ownerSignature", "rootHash", "issuedAt", "expiresAt", "signature"}
	if unpublished, ok := raw["unpublished"]; ok {
		if flag, valid := unpublished.(bool); !valid || !flag {
			return SiteRecord{}, errors.New("invalid site publication state")
		}
		names = append(names, "unpublished")
	}
	if err := expectFields(raw, names...); err != nil {
		return record, err
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return SiteRecord{}, err
	}
	if err := validWindow(record.IssuedAt, record.ExpiresAt, now, 7*24*time.Hour); err != nil {
		return SiteRecord{}, err
	}
	root, err := decodeKey(rootKey)
	if err != nil {
		return SiteRecord{}, err
	}
	delete(raw, "signature")
	if err := verifySignature(root, map[string]any{"purpose": "site-record", "record": raw}, record.Signature); err != nil {
		return SiteRecord{}, fmt.Errorf("site record: %w", err)
	}
	manifest, ok := raw["manifest"].(map[string]any)
	if !ok {
		return SiteRecord{}, errors.New("invalid manifest")
	}
	owner, err := validateManifest(manifest, record.Manifest, networkID)
	if err != nil {
		return SiteRecord{}, err
	}
	payload, err := canonicalizeV1(manifest)
	if err != nil || digestHex(payload) != record.RootHash {
		return SiteRecord{}, errors.New("site root hash does not match")
	}
	if err := verifySignature(owner, map[string]any{"purpose": "site-manifest", "manifest": manifest},
		record.OwnerSignature); err != nil {
		return SiteRecord{}, fmt.Errorf("site owner: %w", err)
	}
	return record, nil
}

func validAPIOrigin(value string, allowLoopback bool) bool {
	origin, err := url.Parse(value)
	if err != nil || len(value) > 255 || origin.Hostname() == "" || origin.User != nil ||
		value != origin.Scheme+"://"+origin.Host || strings.Contains(origin.Host, "%") ||
		origin.Host != strings.ToLower(origin.Host) || strings.HasSuffix(origin.Host, ":") {
		return false
	}
	if origin.Scheme == "https" {
		return origin.Port() != "443"
	}
	host := origin.Hostname()
	return allowLoopback && origin.Scheme == "http" && origin.Port() != "80" && (host == "127.0.0.1" || host == "::1")
}

func validLeaseAddresses(lease NodeLease) bool {
	if lease.WireGuardPublicKey == nil {
		return lease.IPv4 == nil && lease.IPv6 == nil && lease.VPNEndpoint == nil
	}
	key, err := base64.StdEncoding.Strict().DecodeString(*lease.WireGuardPublicKey)
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != *lease.WireGuardPublicKey ||
		strings.Trim(string(key), "\x00") == "" || lease.IPv4 == nil || lease.IPv6 == nil {
		return false
	}
	ipv4, err4 := netip.ParseAddr(*lease.IPv4)
	ipv6, err6 := netip.ParseAddr(*lease.IPv6)
	if err4 != nil || err6 != nil || !ipv4.Is4() || !ipv6.Is6() || ipv6.Zone() != "" {
		return false
	}
	if lease.VPNEndpoint == nil {
		return true
	}
	underlay, err := netip.ParseAddrPort(*lease.VPNEndpoint)
	return err == nil && underlay.Port() != 0 && underlay.Addr().Zone() == ""
}

// VerifyNodeLease verifies the root's signature and the assigned v1 node identity.
// Callers still apply their tier and active/revoked policy to the verified lease.
func VerifyNodeLease(data []byte, rootKey, networkID string, now time.Time) (NodeLease, error) {
	var lease NodeLease
	if len(data) > 8192 {
		return lease, errors.New("node lease exceeds size limit")
	}
	raw, err := parseObject(data)
	if err != nil {
		return lease, err
	}
	if err := expectFields(raw, "protocolVersion", "networkId", "nodeId", "publicKey", "wireguardPublicKey",
		"endpoint", "vpnEndpoint", "ipv4", "ipv6", "tier", "status", "issuedAt", "expiresAt", "signature"); err != nil {
		return lease, err
	}
	if err := json.Unmarshal(data, &lease); err != nil {
		return NodeLease{}, err
	}
	if lease.ProtocolVersion != 1 || lease.NetworkID != networkID || !networkPattern.MatchString(networkID) ||
		(lease.Tier != 2 && lease.Tier != 3) || (lease.Status != "active" && lease.Status != "revoked") {
		return NodeLease{}, errors.New("invalid node lease identity")
	}
	key, err := decodeKey(lease.PublicKey)
	if err != nil || digestHex(key) != lease.NodeID ||
		(lease.Endpoint != nil && !validAPIOrigin(*lease.Endpoint, true)) || !validLeaseAddresses(lease) {
		return NodeLease{}, errors.New("invalid node ID, origin or VPN address")
	}
	if err := validWindow(lease.IssuedAt, lease.ExpiresAt, now, 24*time.Hour); err != nil {
		return NodeLease{}, err
	}
	root, err := decodeKey(rootKey)
	if err != nil {
		return NodeLease{}, err
	}
	delete(raw, "signature")
	if err := verifySignature(root, map[string]any{"purpose": "node-lease", "lease": raw}, lease.Signature); err != nil {
		return NodeLease{}, fmt.Errorf("node lease: %w", err)
	}
	return lease, nil
}
