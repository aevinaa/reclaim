package domain

import "time"

type EpochStatus string

const (
	EpochProposed   EpochStatus = "PROPOSED"
	EpochVoting     EpochStatus = "VOTING"
	EpochAuthorized EpochStatus = "AUTHORIZED"
	EpochActive     EpochStatus = "ACTIVE"
	EpochDegraded   EpochStatus = "DEGRADED"
	EpochRevoking   EpochStatus = "REVOKING"
	EpochRevoked    EpochStatus = "REVOKED"
	EpochExpired    EpochStatus = "EXPIRED"
	EpochFailed     EpochStatus = "FAILED"
)

type PeerStatus string

const (
	PeerVerified    PeerStatus = "VERIFIED"
	PeerSuspect     PeerStatus = "SUSPECT"
	PeerQuarantined PeerStatus = "QUARANTINED"
	PeerRevoked     PeerStatus = "REVOKED"
	PeerOffline     PeerStatus = "OFFLINE"
)

type Peer struct {
	ID                  string     `json:"id"`
	Label               string     `json:"label"`
	PublicKey           string     `json:"public_key"`
	Fingerprint         string     `json:"fingerprint"`
	Roles               []string   `json:"roles"`
	Status              PeerStatus `json:"status"`
	RecoveryParticipant bool       `json:"recovery_participant"`
	LastHeartbeat       time.Time  `json:"last_heartbeat"`
}

type MeshLink struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	Transport string `json:"transport"`
	Verified  bool   `json:"verified"`
}

type MeshNodeEvidence struct {
	PeerID       string   `json:"peer_id"`
	Libp2pPeerID string   `json:"libp2p_peer_id"`
	ListenAddrs  []string `json:"listen_addresses"`
}

type WitnessSignature struct {
	PeerID      string    `json:"peer_id"`
	Signature   string    `json:"signature"`
	WitnessedAt time.Time `json:"witnessed_at"`
}

type TrustCapsule struct {
	CapsuleID           string             `json:"capsule_id"`
	Version             int                `json:"version"`
	CreatedAt           time.Time          `json:"created_at"`
	Environment         string             `json:"environment"`
	WorkloadID          string             `json:"workload_id"`
	ServiceName         string             `json:"service_name"`
	ContainerImage      string             `json:"container_image"`
	ImageDigest         string             `json:"image_digest"`
	ConfigHash          string             `json:"config_hash"`
	Dependencies        []string           `json:"dependencies"`
	AllowedResources    []string           `json:"allowed_resources"`
	AllowedActions      []string           `json:"allowed_actions"`
	NormalIdentity      string             `json:"normal_identity"`
	RecoveryIdentity    string             `json:"recovery_identity"`
	PolicyBundleHash    string             `json:"policy_bundle_hash"`
	RecoveryPriority    int                `json:"recovery_priority"`
	MaximumEmergencyTTL int64              `json:"maximum_emergency_ttl_seconds"`
	PreviousCapsuleHash string             `json:"previous_capsule_hash,omitempty"`
	Witnesses           []WitnessSignature `json:"witness_signatures,omitempty"`
	Status              string             `json:"status"`
	Hash                string             `json:"hash"`
}

type RecoveryEpoch struct {
	EpochID                  string            `json:"epoch_id"`
	IncidentID               string            `json:"incident_id"`
	CreatedAt                time.Time         `json:"created_at"`
	ExpiresAt                time.Time         `json:"expires_at"`
	Status                   EpochStatus       `json:"status"`
	Reason                   string            `json:"reason"`
	Initiator                string            `json:"initiator"`
	Threshold                int               `json:"threshold"`
	ApprovedPeerIDs          []string          `json:"approved_peer_ids"`
	AuthorizedWorkloads      []string          `json:"authorized_workloads"`
	AuthorizedResources      []string          `json:"authorized_resources"`
	MaximumCredentialTTL     int64             `json:"maximum_credential_ttl_seconds"`
	CapsuleVersion           int               `json:"capsule_version"`
	TrustSnapshotHash        string            `json:"trust_snapshot_hash"`
	EphemeralIssuerPublicKey string            `json:"ephemeral_issuer_public_key"`
	AuthorizationSignatures  map[string]string `json:"authorization_signatures"`
	RevocationState          string            `json:"revocation_state"`
}

type EpochAuthorization struct {
	EpochID                  string    `json:"epoch_id"`
	IncidentID               string    `json:"incident_id"`
	CreatedAt                time.Time `json:"created_at"`
	ExpiresAt                time.Time `json:"expires_at"`
	Threshold                int       `json:"threshold"`
	AuthorizedWorkloads      []string  `json:"authorized_workloads"`
	AuthorizedResources      []string  `json:"authorized_resources"`
	MaximumCredentialTTL     int64     `json:"maximum_credential_ttl_seconds"`
	TrustSnapshotHash        string    `json:"trust_snapshot_hash"`
	EphemeralIssuerPublicKey string    `json:"ephemeral_issuer_public_key"`
}

type SignedMessage struct {
	ProtocolVersion int       `json:"protocol_version"`
	Type            string    `json:"type"`
	SenderPeerID    string    `json:"sender_peer_id"`
	MessageID       string    `json:"message_id"`
	Timestamp       time.Time `json:"timestamp"`
	Nonce           string    `json:"nonce"`
	Sequence        uint64    `json:"sequence"`
	IncidentID      string    `json:"incident_id,omitempty"`
	EpochID         string    `json:"epoch_id,omitempty"`
	PayloadHash     string    `json:"payload_hash"`
	Payload         []byte    `json:"payload"`
	Signature       string    `json:"signature"`
}

type AuditEvent struct {
	Sequence     uint64         `json:"sequence"`
	Timestamp    time.Time      `json:"timestamp"`
	EventType    string         `json:"event_type"`
	Actor        string         `json:"actor"`
	IncidentID   string         `json:"incident_id,omitempty"`
	EpochID      string         `json:"epoch_id,omitempty"`
	Payload      map[string]any `json:"payload"`
	PreviousHash string         `json:"previous_hash"`
	CurrentHash  string         `json:"current_hash"`
	Signature    string         `json:"signature"`
}
