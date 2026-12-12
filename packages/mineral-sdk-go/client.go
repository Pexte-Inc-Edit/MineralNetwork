package mineral

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Config pins the expected network and authority before any request is made.
type Config struct {
	Origin            string
	NetworkID         string
	RootPublicKey     string
	AllowLoopbackHTTP bool
}

// APIError is an unsuccessful HTTP response from the configured node.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("MineralNetwork HTTP %d (%s): %s", e.Status, e.Code, e.Message)
}

type observedVersion struct {
	version     int64
	hash        string
	unpublished bool
}

// Client fetches records from exactly one configured origin. Its memory retains
// the highest verified site version for the life of the client.
type Client struct {
	config Config
	http   *http.Client
	now    func() time.Time
	mutex  sync.Mutex
	seen   map[string]observedVersion
}

func NewClient(config Config) (*Client, error) {
	if !validAPIOrigin(config.Origin, config.AllowLoopbackHTTP) || !networkPattern.MatchString(config.NetworkID) {
		return nil, errors.New("invalid MineralNetwork origin or network ID")
	}
	if _, err := decodeKey(config.RootPublicKey); err != nil {
		return nil, err
	}
	return &Client{
		config: config,
		now:    time.Now,
		http: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		seen: make(map[string]observedVersion),
	}, nil
}

func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.config.Origin+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		details := struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}{}
		apiError := &APIError{Status: response.StatusCode, Code: "http_error", Message: http.StatusText(response.StatusCode)}
		if err := json.NewDecoder(io.LimitReader(response.Body, 8192)).Decode(&details); err == nil {
			if details.Error.Code != "" {
				apiError.Code = details.Error.Code
			}
			if details.Error.Message != "" {
				apiError.Message = details.Error.Message
			}
		}
		return nil, apiError
	}
	if response.ContentLength > limit {
		return nil, errors.New("response exceeds its size limit")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("response exceeds its size limit")
	}
	return data, nil
}

func (c *Client) remember(record SiteRecord) error {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	version := record.Manifest.Version
	current, exists := c.seen[record.Manifest.SiteID]
	if !exists && len(c.seen) >= 4096 {
		return errors.New("site verification cache limit reached")
	}
	if exists && (version < current.version ||
		(version == current.version && (record.RootHash != current.hash || (current.unpublished && !record.Unpublished))) ||
		(version == current.version+1 && (record.Manifest.PreviousRootHash == nil ||
			*record.Manifest.PreviousRootHash != current.hash))) {
		return errors.New("signed site record would roll back known state")
	}
	c.seen[record.Manifest.SiteID] = observedVersion{version, record.RootHash, record.Unpublished}
	return nil
}

func (c *Client) siteRecord(ctx context.Context, path string) (SiteRecord, error) {
	data, err := c.get(ctx, path, maxRecord)
	if err != nil {
		return SiteRecord{}, err
	}
	return VerifySiteRecord(data, c.config.RootPublicKey, c.config.NetworkID, c.now())
}

// Resolve verifies the record for an internal .mineral or .pexte name.
func (c *Client) Resolve(ctx context.Context, address string) (SiteRecord, error) {
	if !validAddress(address) {
		return SiteRecord{}, errors.New("invalid MineralNetwork address")
	}
	record, err := c.siteRecord(ctx, "/v1/resolve/"+address)
	if err != nil {
		return SiteRecord{}, err
	}
	if record.Manifest.Address != address {
		return SiteRecord{}, errors.New("site record belongs to another address")
	}
	if err := c.remember(record); err != nil {
		return SiteRecord{}, err
	}
	if record.Unpublished {
		return SiteRecord{}, errors.New("site is unpublished")
	}
	return record, nil
}

// Site reads one signed record by ID, including any signed unpublish record.
func (c *Client) Site(ctx context.Context, siteID string) (SiteRecord, error) {
	if !hashPattern.MatchString(siteID) {
		return SiteRecord{}, errors.New("invalid site ID")
	}
	record, err := c.siteRecord(ctx, "/v1/sites/"+siteID)
	if err != nil {
		return SiteRecord{}, err
	}
	if record.Manifest.SiteID != siteID {
		return SiteRecord{}, errors.New("site record belongs to another ID")
	}
	if err := c.remember(record); err != nil {
		return SiteRecord{}, err
	}
	return record, nil
}

func (c *Client) nodeLease(ctx context.Context, path string) (NodeLease, error) {
	data, err := c.get(ctx, path, 8192)
	if err != nil {
		return NodeLease{}, err
	}
	return VerifyNodeLease(data, c.config.RootPublicKey, c.config.NetworkID, c.now())
}

// Node retrieves the signed lease from a MineralRoot origin.
func (c *Client) Node(ctx context.Context, nodeID string) (NodeLease, error) {
	if !hashPattern.MatchString(nodeID) {
		return NodeLease{}, errors.New("invalid node ID")
	}
	lease, err := c.nodeLease(ctx, "/v1/nodes/"+nodeID)
	if err != nil {
		return NodeLease{}, err
	}
	if lease.NodeID != nodeID {
		return NodeLease{}, errors.New("node lease belongs to another ID")
	}
	return lease, nil
}

// ServerLease checks that the configured PexteServer currently holds tier 2 status.
func (c *Client) ServerLease(ctx context.Context) (NodeLease, error) {
	lease, err := c.nodeLease(ctx, "/v1/server/lease")
	if err != nil {
		return NodeLease{}, err
	}
	if lease.Tier != 2 || lease.Status != "active" || lease.Endpoint == nil || *lease.Endpoint != c.config.Origin {
		return NodeLease{}, errors.New("PexteServer origin lacks active tier 2 approval")
	}
	return lease, nil
}

// Blob retrieves a PexteServer asset and verifies its signed descriptor.
func (c *Client) Blob(ctx context.Context, asset Asset) ([]byte, error) {
	if !hashPattern.MatchString(asset.Hash) || asset.Size < 0 || asset.Size > MaxAssetSize {
		return nil, errors.New("invalid asset descriptor")
	}
	data, err := c.get(ctx, "/v1/blobs/"+asset.Hash, asset.Size)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != asset.Size || digestHex(data) != asset.Hash {
		return nil, errors.New("asset bytes do not match the descriptor")
	}
	return data, nil
}
