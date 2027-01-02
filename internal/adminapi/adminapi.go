// Package adminapi provides the human-facing admin HTTP API of open-unifi:
// JSON REST endpoints under /api/v1, the embedded single-page web console
// at /, and a plain /healthz probe.
//
// adminapi defines the Backend CONTRACT in this file; the app lane
// (internal/app) implements it over internal/store. The internal imports
// this package makes are TWO: store (MAC identity only — store.CanonicalMAC
// in helpers.go is the controller's single normalizer, so the REST
// boundary and every record write agree on canonical 12-hex; a private
// copy here once silently split device identity between the two lanes)
// and metrics (the /metrics handler wiring and its request instrumentation).
// Device PATCH validation adds a THIRD, one-directional edge: systemcfg
// (the fail-closed RFC 4253 authorized_keys parser is the controller's
// single key validator — the app verb and this REST layer fence through it;
// systemcfg does not import this package, so the edge cannot cycle). The
// WLAN types are aliases of internal/wireless (a leaf that imports only
// store), a FOURTH one-directional edge, so the admin wire and the stored
// record share one type.
package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/lucavb/open-unifi/internal/metrics"
	"github.com/lucavb/open-unifi/internal/wireless"
)

// Config is the minimal wiring input for New.
type Config struct {
	// AdminToken: when non-empty, ALL /api requests (GET included) AND
	// /metrics must carry "Authorization: Bearer <token>"; only /healthz and
	// / (web console) stay open.
	// Empty string disables authentication entirely.
	AdminToken string

	// Logger receives server-side diagnostics for events that are
	// deliberately NOT echoed to the client (opaque 500 bodies — see
	// handleBackendErr). Optional: nil ⇒ slog.Default(), so callers that
	// construct Config{} unchanged keep compiling.
	Logger *slog.Logger
}

// DeviceView is the read model for one managed device.
// Actions mirrors what this device/record currently allows (e.g. "delete").
type DeviceView struct {
	MAC      string `json:"mac"`
	Name     string `json:"name,omitempty"`
	Model    string `json:"model,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	IP       string `json:"ip,omitempty"`
	State    int    `json:"state"`
	LastSeen int64  `json:"last_seen,omitempty"`
	// CfgVersion is the desired configuration version last sent by the
	// controller. It is omitted when the store has no desired version.
	CfgVersion string `json:"cfg_version,omitempty"`
	// AppliedCfg is the configuration version last reported by the device.
	// It is omitted when the device has not reported one.
	AppliedCfg string `json:"applied_cfg,omitempty"`
	// InSync reports runtime WLAN delivery, not cfgversion echo equality. It
	// is true only after the latest vap_table shows every enabled desired
	// SSID RUNNING (SSID-presence check). It does NOT verify per-radio
	// placement or that deleted WLANs have disappeared — that strict check
	// lives in DeliveryState.Settle, which runs before this
	// view is served on every inform. nil means runtime evidence is absent.
	InSync *bool `json:"in_sync,omitempty"`
	// WLAN delivery is controller-side bookkeeping. It is independent of
	// cfgversion, which is not proof that the device applied system_cfg.
	WLANDeliveryStatus string `json:"wlan_delivery_status,omitempty"`
	WLANDeliveryCount  int    `json:"wlan_delivery_count,omitempty"`
	WLANLastAttempt    int64  `json:"wlan_last_attempt,omitempty"`
	// VAPsNotRunning is the devname-level runtime view (the SSID-presence
	// InSync bar above cannot see it): the planned vap devnames ("ath<N>",
	// wireless.MissingVaps over the same plan the engine provisions from)
	// that the device's vap_table does not show RUN. nil (omitted) when
	// every planned vap is running OR the device reported no table this
	// inform (unknown — never a positive gap). Live firmware 6.8.2.15592
	// materializes new vap interfaces only at boot, so a planned devname
	// sitting absent/not-RUN across settled informs is a boot-requiring
	// gap this field makes visible.
	VAPsNotRunning []string `json:"vaps_not_running,omitempty"`
	SiteID         string   `json:"site_id,omitempty"`
	// LEDOverride is the admin-set per-device LED override (record field
	// led_override, docs/PROTOCOL-mgmt.md §2): "" (omitted) = the jar's
	// "default" (follow the site default), "on", "off". Read-only here.
	LEDOverride string `json:"led_override,omitempty"`
	// LEDOverrideColorBrightness is the admin-set ledbar brightness knob
	// (record field led_override_color_brightness — the §12 block's
	// device.getInt read, config_String.txt:2627-2640): nil (omitted) =
	// the jar default 100; 0..100 the admin's explicit pick, where
	// explicit 0 is VALID (LED bar dark — the reason the field is a
	// pointer). Read-only here.
	LEDOverrideColorBrightness *int `json:"led_override_color_brightness,omitempty"`
	// LEDOverrideColor is the admin-set ledbar color knob (record field
	// led_override_color — the §12 block's device.getString read,
	// config_String.txt:2661-2678): "" (omitted) = the jar default
	// "#0000ff". Stored verbatim with NO format validation: the §12
	// render owns the fallback (Color.decode — unparseable values land
	// on #0000ff, per the packet), so the API does not second-guess it.
	// Read-only here.
	LEDOverrideColor string `json:"led_override_color,omitempty"`
	// SSHPassword is the admin-set per-device SSH login password (the
	// typed store.Device field's read-back). "" (omitted) = stop
	// managing: the render reuses the last controller-pushed password
	// hash, so the device keeps its current password; an explicit non-empty
	// set changes it. The password IS echoed — the SiteSettingsView
	// doctrine: this is the admin's own surface (the record's admin
	// owner), and the Terraform open-unifi_access_point provider needs
	// the plaintext read-back for its drift detection. Read-only here.
	SSHPassword string `json:"ssh_password,omitempty"`
	// RegulatoryCountryCode is the admin-set ISO 3166-1 numeric code; 0
	// (omitted) = unset (render default 840).
	RegulatoryCountryCode int `json:"regulatory_country_code,omitempty"`
	// SSHPublicKeys are the ordered authorized_keys lines managed for this
	// device. Echoed for drift detection (not sensitive).
	SSHPublicKeys []string `json:"ssh_public_keys,omitempty"`
	// PendingCommand is the read-only armed remote-command state: "reboot"
	// when the armed §6.5 reboot flag is set, "factory-reset" when the
	// armed §6.6 setdefault flag is set (outranking reboot, matching the
	// engine's emission precedence), "cmd" when a §6.3 stored task is
	// armed (last in the armed chain), "" (omitted) when no command is
	// armed. The value names the _type the device's NEXT inform will
	// carry. The engine consumes the arming one-shot on that inform; the
	// value returning to "" is the operator's consumed/done signal.
	PendingCommand string   `json:"pending_command,omitempty"`
	Actions        []string `json:"actions,omitempty"`
}

// DevicePatch contains the mutable administrative device fields. Pointers
// distinguish an omitted field from an explicit clear.
type DevicePatch struct {
	Name   *string `json:"name,omitempty"`
	SiteID *string `json:"site_id,omitempty"`
	// LEDOverride sets/clears the per-device LED override. nil = leave
	// unchanged; "default" = explicit clear back to the site default; "on"
	// / "off" = the two override states (values validated by
	// ValidateLEDOverride).
	LEDOverride *string `json:"led_override,omitempty"`
	// LEDOverrideColorBrightness sets/clears the ledbar brightness knob
	// (0..100, validated by ValidateLEDOverrideColorBrightness). nil =
	// leave unchanged; 100 = the explicit clear back to the jar default
	// (the record stores nil); any other value in domain — including 0 —
	// is the admin's explicit pick.
	LEDOverrideColorBrightness *int `json:"led_override_color_brightness,omitempty"`
	// LEDOverrideColor sets/clears the ledbar color knob, stored VERBATIM
	// with no format validation — the §12 render owns the fallback
	// (Color.decode; unparseable values land on #0000ff,
	// config_String.txt:2669-2678), and the packet proves the jar accepts
	// any string here. nil = leave unchanged; "" = the explicit clear
	// back to the jar default.
	LEDOverrideColor *string `json:"led_override_color,omitempty"`
	// SSHPassword sets/stops managing the per-device SSH password (the
	// typed store.Device field; the site-wide Device SSH password is
	// REMOVED). nil = leave unchanged; a non-empty value sets the
	// password (an effective change — cfgversion mints); "" = the
	// explicit clear = stop managing (the device keeps its current password;
	// the render reuses the last controller-pushed hash). "" is ALLOWED
	// through REST as the clear route (route-note: pre-validation polish
	// hosts no further checks in this phase — the handler passes any
	// string through, exactly like the verbatim LEDOverrideColor knob).
	SSHPassword *string `json:"ssh_password,omitempty"`
	// RegulatoryCountryCode sets/clears the per-device regulatory country.
	// nil = leave unchanged; 0 = unset (render default 840).
	RegulatoryCountryCode *int `json:"regulatory_country_code,omitempty"`
	// SSHPublicKeys replaces the managed authorized_keys list. nil = leave
	// unchanged; present (including empty) = wholesale replace.
	SSHPublicKeys *[]string `json:"ssh_public_keys,omitempty"`
}

// DeviceUpsert is the request body for manual device registration ("adopt
// whitelist"); the backend records it in state PENDING.
type DeviceUpsert struct {
	MAC    string `json:"mac"`
	Name   string `json:"name,omitempty"`
	SiteID string `json:"site_id,omitempty"`
}

// PendingView is a discovery-beacon candidate waiting for adoption. Name
// is filled only when the MAC has an existing StatePending record
// (demoted-by-factory-reset or freshly promoted) — stranger candidates
// render without it.
type PendingView struct {
	MAC    string `json:"mac"`
	Source string `json:"source,omitempty"`
	Name   string `json:"name,omitempty"`
}

// Wlan is one wireless network entry in the whole-doc wireless config. It is
// the shared wireless.Wlan: its JSON tags are the admin wire, so the stored
// record, the Provisioning plan and this API speak one type (no converters).
type Wlan = wireless.Wlan

// RadiusServer is one auth server of a WLAN's inline RADIUS profile: ip plus
// an optional port (0 = the system_cfg 1812 default).
type RadiusServer = wireless.RadiusServer

// RadiusAcctServer is one accounting server of a WLAN's inline RADIUS
// profile (§12 row 1013): ip plus an optional port (0 = the system_cfg 1813
// default). No per-server secret: every acct row carries the profile-level
// radius_secret, like the auth rows.
type RadiusAcctServer = wireless.RadiusAcctServer

// WlansEnvelope is the whole-document wireless config. PUT replaces it
// wholesale (terraform-reconcilable); future refinements may apply subsets.
type WlansEnvelope struct {
	Wlans []Wlan `json:"wlans"`
}

// BlockedClientsView is the admin-facing projection of the per-device
// blocked-client set — the admin-owned record row behind the blocked_sta
// wire field (docs/PROTOCOL-mgmt.md §4/§6.2(d)). MACs are colon-hex in the
// set's canonical (sorted) order; Blocked is never nil so the JSON is
// always a list, never null.
type BlockedClientsView struct {
	MAC     string   `json:"mac"`
	Blocked []string `json:"blocked"`
}

// ClientView is one client session row of a device: the controller-owned
// session bookkeeping the inform path derives from decoded full-inform
// station data (a client present in one full inform and absent in the
// next has disconnected). Rows persist after disconnect (connected=false)
// — presence across consecutive full informs is what a session is, and
// sparse heartbeats never wipe rows (device-refreshable caps semantics).
// MACs are colon-hex in the rows' canonical (sorted) order.
type ClientView struct {
	MAC       string `json:"mac"`
	Connected bool   `json:"connected"`
	// LastSeen is the unix-seconds timestamp of the last full inform whose
	// station table proved the client present (omitted when the device
	// clock is unknown, i.e. the row predates session timestamps).
	LastSeen int64 `json:"last_seen,omitempty"`
}

// SiteClientView is one client aggregated across ALL devices: the freshest
// session row wins, so a connected client shows the AP it is on now and a
// disconnected one the AP it was last seen on. MACs are colon-hex.
type SiteClientView struct {
	MAC       string `json:"mac"`
	Hostname  string `json:"hostname,omitempty"`
	IP        string `json:"ip,omitempty"`
	Connected bool   `json:"connected"`
	// AP/APName identify the current (or, when disconnected, last) AP.
	AP      string `json:"ap"`
	APName  string `json:"ap_name,omitempty"`
	SSID    string `json:"ssid,omitempty"`
	Radio   string `json:"radio,omitempty"`
	Channel int    `json:"channel,omitempty"`
	// Since is the unix-seconds start of the association (0 = unknown).
	Since    int64 `json:"since,omitempty"`
	LastSeen int64 `json:"last_seen,omitempty"`
}

// EventView is one client event (see internal/clientevents.Event; same
// JSON shape, mirroring the official controller's stat/event documents).
type EventView struct {
	Key         string `json:"key"`
	Time        int64  `json:"time"` // unix milliseconds
	Datetime    string `json:"datetime"`
	Client      string `json:"client"`
	Hostname    string `json:"hostname,omitempty"`
	IP          string `json:"ip,omitempty"`
	AP          string `json:"ap,omitempty"`
	APName      string `json:"ap_name,omitempty"`
	APFrom      string `json:"ap_from,omitempty"`
	APFromName  string `json:"ap_from_name,omitempty"`
	APTo        string `json:"ap_to,omitempty"`
	APToName    string `json:"ap_to_name,omitempty"`
	SSID        string `json:"ssid,omitempty"`
	Radio       string `json:"radio,omitempty"`
	RadioFrom   string `json:"radio_from,omitempty"`
	RadioTo     string `json:"radio_to,omitempty"`
	Channel     int    `json:"channel,omitempty"`
	ChannelFrom int    `json:"channel_from,omitempty"`
	ChannelTo   int    `json:"channel_to,omitempty"`
	Duration    int64  `json:"duration,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
	Msg         string `json:"msg"`
}

// EventsQuery filters the client event log. Zero fields match everything.
type EventsQuery struct {
	Client string // colon-hex client MAC
	AP     string // colon-hex AP MAC; matches ap, ap_from and ap_to
	Key    string // e.g. EVT_WU_Roam
	Since  time.Time
	Until  time.Time
	Limit  int
}

// EventsView is the client event log. Enabled is false when client history
// is not switched on (--client-history); Events is then empty. Events is
// never null and is ordered newest first.
type EventsView struct {
	Enabled bool        `json:"enabled"`
	Events  []EventView `json:"events"`
}

// AssignmentView is one stretch a client spent on one AP. To is 0 while
// the stretch is ongoing. Times are unix milliseconds.
type AssignmentView struct {
	AP      string `json:"ap"`
	APName  string `json:"ap_name,omitempty"`
	SSID    string `json:"ssid,omitempty"`
	Channel int    `json:"channel,omitempty"`
	From    int64  `json:"from"`
	To      int64  `json:"to,omitempty"`
}

// ClientHistoryView is a client's AP assignment history, oldest first.
// Enabled is false when client history is off; Intervals is never null.
type ClientHistoryView struct {
	Enabled   bool             `json:"enabled"`
	Client    string           `json:"client"`
	Intervals []AssignmentView `json:"intervals"`
}

// blockClientRequest is the POST body of the block route: the client MAC in
// any common spelling (normalized at the boundary).
type blockClientRequest struct {
	MAC string `json:"mac"`
}

// cmdTaskRequest is the POST body of the §6.3 stored-task enqueue route:
// the cmd string to queue for the device (validated by ValidateCmdString,
// stored verbatim — the replay copies it byte-for-byte).
type cmdTaskRequest struct {
	Cmd string `json:"cmd"`
}

// RadioTxPower is the admin txpower intent value: the literal "auto" or
// a whole number of dBm. Decoding accepts exactly those two shapes
// (everything else is a decode error → HTTP 400); the backend
// range-checks the dBm value against the device-reported
// [min_txpower, max_txpower].
type RadioTxPower struct {
	Auto bool
	DBm  int
}

// String returns the emitted row value ("auto" or the dBm integer).
func (t RadioTxPower) String() string {
	if t.Auto {
		return "auto"
	}
	return strconv.Itoa(t.DBm)
}

func (t RadioTxPower) MarshalJSON() ([]byte, error) {
	if t.Auto {
		return []byte(`"auto"`), nil
	}
	return []byte(strconv.Itoa(t.DBm)), nil
}

func (t *RadioTxPower) UnmarshalJSON(b []byte) error {
	if string(b) == `"auto"` {
		t.Auto, t.DBm = true, 0
		return nil
	}
	var n float64
	if err := json.Unmarshal(b, &n); err != nil || n != math.Trunc(n) || math.Abs(n) > 1e6 {
		return errors.New(`txpower must be "auto" or a whole number of dBm`)
	}
	t.Auto, t.DBm = false, int(n)
	return nil
}

// RadioIntentUpsert is the request body for PUT
// /api/v1/devices/{mac}/radios/{radio}. PUT replaces that radio's admin
// intent WHOLESALE (the same doctrine as the wireless envelope): every
// absent field is cleared and the device's radio_table echo takes over
// that row again. `null` equals absent — wholesale semantics make the
// distinction moot.
type RadioIntentUpsert struct {
	// Channel: nil = clear; 0 = explicit auto; otherwise the channel
	// number. Band legality is checked by the backend against the
	// device's radio_table band token (HTTP 409 on violation).
	Channel *int `json:"channel,omitempty"`
	// Txpower: nil = clear; "auto" or a whole dBm number bounded by the
	// device-reported min/max_txpower (HTTP 409 on violation).
	Txpower *RadioTxPower `json:"txpower,omitempty"`
}

// RadioView is the read model for one device radio: the
// device-refreshable echo (radio_table passthrough, formatted exactly as
// the renderer emits it) plus the admin-owned intent layer that overrides
// it at emission time. Nil intent fields mean "no intent — the echo is
// what a push carries".
type RadioView struct {
	Name string `json:"name"`
	Band string `json:"band"`
	// Echo*: the values the radio_table currently reports, formatted as
	// the renderer emits them (defaults "0"/"auto" when the device
	// reports none).
	EchoChannel string `json:"echo_channel"`
	EchoTxPower string `json:"echo_tx_power"`
	// EchoTxPowerMode is context for the documented omission: intent
	// never touches the txpower_mode row (admin-side semantics
	// unrecovered from the jar), so a fixed dBm intent can coexist with
	// mode "auto" — docs/PROTOCOL-systemcfg-wireless.md §8.
	EchoTxPowerMode string  `json:"echo_tx_power_mode"`
	Channel         *string `json:"channel,omitempty"`
	Txpower         *string `json:"txpower,omitempty"`
}

// Backend is the storage/service contract implemented by the server lane.
type Backend interface {
	ListDevices(ctx context.Context) []DeviceView
	GetDevice(ctx context.Context, mac string) (DeviceView, error)
	PatchDevice(ctx context.Context, mac string, patch DevicePatch) (DeviceView, error)
	// CreateDevice registers a device manually (state PENDING = adopt whitelist).
	CreateDevice(ctx context.Context, up DeviceUpsert) (DeviceView, error)
	DeleteDevice(ctx context.Context, mac string) error
	// Blocked-client set of a device (the admin-owned row the inform path
	// preserves verbatim; block/unblock changes ride full provisioning
	// exactly like a WLAN envelope change).
	//
	// Wire contract: BlockClient is IDEMPOTENT (blocking an already-blocked
	// client is a 200 with the unchanged set); UnblockClient returns
	// ErrNotFound when the client is not currently blocked; all three
	// return ErrNotFound when the DEVICE does not exist.
	ListBlockedClients(ctx context.Context, mac string) (BlockedClientsView, error)
	BlockClient(ctx context.Context, mac, client string) (BlockedClientsView, error)
	UnblockClient(ctx context.Context, mac, client string) (BlockedClientsView, error)
	// ListDeviceClients returns the device's client sessions — the
	// controller-owned rows the inform path derives from decoded station
	// data — in canonical (sorted) MAC order. Rows persist after
	// disconnect (connected=false); a device with no recorded sessions
	// lists empty (never null). Unknown MACs are ErrNotFound.
	ListDeviceClients(ctx context.Context, mac string) ([]ClientView, error)
	// ListClients aggregates the session rows of all devices into one entry
	// per client MAC (freshest row wins), connected clients first. Works
	// without client history; never nil.
	ListClients(ctx context.Context) []SiteClientView
	// ListEvents returns the persisted client event log, newest first. When
	// client history is off it returns Enabled=false and no events.
	ListEvents(ctx context.Context, q EventsQuery) EventsView
	// GetClientHistory returns one client's AP assignment history (Enabled
	// =false when client history is off). mac is colon-hex.
	GetClientHistory(ctx context.Context, mac string) ClientHistoryView
	// ListPending returns discovery-beacon candidates.
	ListPending(ctx context.Context) []PendingView
	// AdoptPending attempts adoption of a pending candidate.
	//
	// Wire contract: on success the response DeviceView carries
	// State 1 (pending) — adoption here only puts the MAC on the inform
	// adopt whitelist; the native PENDING state is what the device record
	// holds until the inform handshake completes.
	//
	// Set-inform push addendum (lab-only, --allow-ssh-set-inform-push):
	// when the push lane is armed and the MAC's pending-candidate note is
	// an announce-derived factory mark (discovery note with factory=true),
	// a successful adopt ALSO means one SSH set-inform push was delivered;
	// a push failure is returned as a wrapped ErrSetInformPushFailed
	// (HTTP 502) with the whitelist promotion left standing — re-clicking
	// Adopt re-attempts the push. Every other candidate shape keeps the
	// whitelist-arming-only semantics above.
	AdoptPending(ctx context.Context, mac string) (DeviceView, error)
	// RebootDevice arms the remote reboot (docs/PROTOCOL-mgmt.md §6.5):
	// the device's NEXT decoded inform answers
	// {"_type":"reboot","reboot_type":"soft"} and the arming is consumed.
	// Arming is idempotent and one-shot; it leaves the record's state,
	// per-device key and cfgversion untouched (no §6.2 mint site exists
	// for the reboot response). Unknown MACs are a wrapped ErrNotFound.
	RebootDevice(ctx context.Context, mac string) (DeviceView, error)
	// FactoryResetDevice arms the factory reset (docs/PROTOCOL-mgmt.md §6.6):
	// setdefault retries on the retained assigned key until an encrypted
	// factory-key status inform confirms reset and continues ordinary
	// adoption. Like RebootDevice, arming changes only the admin flag.
	FactoryResetDevice(ctx context.Context, mac string) (DeviceView, error)
	// EnqueueDeviceCmd stores a §6.3 cmd task for the device
	// (docs/PROTOCOL-mgmt.md §6.3): the device's NEXT decoded inform
	// answers {"_type":"cmd", <stored task fields verbatim>} — the row's
	// cmd and mac keys exactly as stored — and the arming is consumed
	// one-shot. At most one task is armed per device; a second enqueue
	// REPLACES the armed task (§6.3 silent on enqueue, chosen: overwrite).
	// Like the arming routes, enqueue touches nothing else on the record
	// (no §6.2 mint site exists for the replay). The cmd string must pass
	// ValidateCmdString (the route 400s before the backend runs). Unknown
	// MACs are a wrapped ErrNotFound.
	EnqueueDeviceCmd(ctx context.Context, mac, cmd string) (DeviceView, error)
	GetDeviceWireless(ctx context.Context, mac string) (WlansEnvelope, error)
	PutDeviceWireless(ctx context.Context, mac string, env WlansEnvelope) error
	CreateDeviceWlan(ctx context.Context, mac string, wlan Wlan) (Wlan, error)
	GetDeviceWlan(ctx context.Context, mac, name string) (Wlan, error)
	UpdateDeviceWlan(ctx context.Context, mac, name string, wlan Wlan) (Wlan, error)
	DeleteDeviceWlan(ctx context.Context, mac, name string) error
	// ListDeviceRadios returns the per-radio view (device echo + admin
	// intent) in radio_table name order. Unknown MACs are ErrNotFound.
	ListDeviceRadios(ctx context.Context, mac string) ([]RadioView, error)
	// PutDeviceRadioIntent replaces the radio's admin channel/txpower
	// intent wholesale (RadioIntentUpsert semantics) and returns the
	// updated view. An EFFECTIVE change bumps the device's cfgversion —
	// the jar's operator-save trigger — so the next inform
	// full-provisions the intent; idempotent writes do not bump. Unknown
	// MACs/radio names are ErrNotFound; band/bounds violations are
	// ErrConflict.
	PutDeviceRadioIntent(ctx context.Context, mac, radio string, up RadioIntentUpsert) (RadioView, error)
	// DeleteDeviceRadioIntent clears the radio's admin intent (the
	// device's radio_table echo takes over again). An effective change
	// bumps the device's cfgversion like PutDeviceRadioIntent.
	DeleteDeviceRadioIntent(ctx context.Context, mac, radio string) (RadioView, error)
}

// version is what /api/v1/whoami reports.
var version = func() string {
	if stampedVersion != "" {
		return stampedVersion
	}
	var revision, suffix string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision":
				revision = s.Value
			case s.Key == "vcs.modified" && s.Value == "true":
				suffix = "-dirty"
			}
		}
	}
	if len(revision) < 7 {
		return "dev"
	}
	return "sha-" + revision[:7] + suffix
}()

// stampedVersion is set at link time by builds that have no git metadata,
// such as the container image.
var stampedVersion string

// ---- Low-cardinality metrics route labels ------------------------------

const (
	routeDevicesList        = "/api/v1/devices"
	routeDeviceItem         = "/api/v1/devices/{mac}"
	routeDeviceClients      = "/api/v1/devices/{mac}/clients"
	routeSiteClients        = "/api/v1/clients"
	routeClientHistory      = "/api/v1/clients/{mac}/history"
	routeEvents             = "/api/v1/events"
	routeDeviceReboot       = "/api/v1/devices/{mac}/reboot"
	routeDeviceFactoryReset = "/api/v1/devices/{mac}/factory-reset"
	routeDeviceCmd          = "/api/v1/devices/{mac}/cmd"
	routeRadiosList         = "/api/v1/devices/{mac}/radios"
	routeRadioIntent        = "/api/v1/devices/{mac}/radios/{radio}"
	routePendingList        = "/api/v1/pending"
	routePendingAdopt       = "/api/v1/pending/{mac}/adopt"
	routeDeviceWireless     = "/api/v1/devices/{mac}/wireless"
	routeDeviceWlanItem     = "/api/v1/devices/{mac}/wireless/{name}"
	routeWhoAmI             = "/api/v1/whoami"
	routeOther              = "/api/other"
	apiPrefix               = "/api/"
)

// classifyRoute turns the ServeMux pattern into a bounded-cardinality
// metrics label. Method-based mux patterns already include the method
// (e.g. "GET /api/v1/devices/{mac}"), so no extra prefixing is needed.
func classifyRoute(method, pattern, path string) string {
	if pattern != "" {
		return pattern
	}
	if strings.HasPrefix(path, apiPrefix) {
		return method + " " + routeOther
	}
	return ""
}

// New returns the root HTTP handler for the admin API.
func New(cfg Config, be Backend) http.Handler {
	// Logger is optional: nil ⇒ process default (callers constructing
	// Config{} keep working).
	lg := cfg.Logger
	if lg == nil {
		lg = slog.Default()
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/devices", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, devicesEnvelope{be.ListDevices(r.Context())})
	}))
	mux.HandleFunc("POST /api/v1/devices", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		var up DeviceUpsert
		if err := readJSON(w, r, &up); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		mac, err := normalizeMAC(up.MAC)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		up.MAC = mac
		if up.Name != "" {
			if msg := ValidateDeviceName(up.Name); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		// Site gate mirrors PATCH (the Backend fences garbage site_id at
		// 409; a garbage row must never become 201-created state). "" is
		// NOT a legal create value here either — create has no pointer
		// semantics to lean on, so a supplied site_id must be a real site.
		if up.SiteID != "" {
			if msg := ValidateSiteID(up.SiteID); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		dv, err := be.CreateDevice(r.Context(), up)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusCreated, dv)
	}))
	mux.HandleFunc("GET /api/v1/devices/{mac}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		dv, err := be.GetDevice(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	mux.HandleFunc("PATCH /api/v1/devices/{mac}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		var patch DevicePatch
		if err := readJSON(w, r, &patch); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		if patch.SiteID != nil {
			if msg := ValidateSiteID(*patch.SiteID); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		if patch.Name != nil {
			if msg := ValidateDeviceName(*patch.Name); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		if patch.LEDOverride != nil {
			if msg := ValidateLEDOverride(*patch.LEDOverride); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		if patch.LEDOverrideColorBrightness != nil {
			if msg := ValidateLEDOverrideColorBrightness(*patch.LEDOverrideColorBrightness); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		if patch.RegulatoryCountryCode != nil {
			if msg := ValidateRegulatoryCountryCode(*patch.RegulatoryCountryCode); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		if patch.SSHPublicKeys != nil {
			if msg := ValidateSSHPublicKeyLines(*patch.SSHPublicKeys); msg != "" {
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
		}
		dv, err := be.PatchDevice(r.Context(), mac, patch)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	mux.HandleFunc("DELETE /api/v1/devices/{mac}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		if err := be.DeleteDevice(r.Context(), mac); err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "mac": mac})
	}))
	// Remote lifecycle commands (§6.5/§6.6): both only ARM the record —
	// the response the device sees rides its next inform, not this HTTP
	// reply. The 200 body is the (unchanged) device view.
	mux.HandleFunc("POST /api/v1/devices/{mac}/reboot", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		dv, err := be.RebootDevice(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	mux.HandleFunc("POST /api/v1/devices/{mac}/factory-reset", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		dv, err := be.FactoryResetDevice(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	// §6.3 stored-task enqueue: like the arming routes, the HTTP reply only
	// records the admin intent — the device sees the replayed task as its
	// NEXT inform response, not on this request. The 200 body is the
	// (otherwise unchanged) device view.
	mux.HandleFunc("POST /api/v1/devices/{mac}/cmd", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		var req cmdTaskRequest
		if err := readJSON(w, r, &req); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		if msg := ValidateCmdString(req.Cmd); msg != "" {
			writeErr(w, http.StatusBadRequest, "invalid cmd: "+msg)
			return
		}
		dv, err := be.EnqueueDeviceCmd(r.Context(), mac, req.Cmd)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	// Blocked-client set of one device. GET lists; POST adds one client
	// (idempotent state change — a repeat POST while the set is unchanged
	// is a 200 with the unchanged set, not a 409: the set is a projection
	// of admin intent, not an inventory with identity); DELETE removes one
	// client and 404s when it was not blocked (mirroring the
	// DeleteDevice/DeleteWlan not-found semantics).
	mux.HandleFunc("GET /api/v1/devices/{mac}/blocked", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		v, err := be.ListBlockedClients(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))
	mux.HandleFunc("POST /api/v1/devices/{mac}/blocked", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		var req blockClientRequest
		if err := readJSON(w, r, &req); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		client, err := normalizeMAC(req.MAC)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid client mac: "+err.Error())
			return
		}
		v, err := be.BlockClient(r.Context(), mac, client)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))
	mux.HandleFunc("DELETE /api/v1/devices/{mac}/blocked/{client}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		client, err := normalizeMAC(r.PathValue("client"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid client mac: "+err.Error())
			return
		}
		v, err := be.UnblockClient(r.Context(), mac, client)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, v)
	}))
	// Client sessions of one device: the controller-owned rows the inform
	// path derives from decoded station data (read-only projection — the
	// admin API neither writes nor clears sessions; the inform path owns
	// them). The listing is never null: a device that never carried
	// stations lists empty.
	mux.HandleFunc("GET /api/v1/devices/{mac}/clients", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		clients, err := be.ListDeviceClients(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, clientsEnvelope{clients})
	}))
	// Site-wide clients: every device's session rows folded into one entry
	// per client (the AP it is on now, or was last seen on). Works with
	// client history off — it reads the live session rows only.
	mux.HandleFunc("GET "+routeSiteClients, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		clients := be.ListClients(r.Context())
		if clients == nil {
			clients = []SiteClientView{}
		}
		writeJSON(w, http.StatusOK, siteClientsEnvelope{clients})
	}))
	// Client event log (opt-in --client-history): connected, disconnected
	// and roamed events, newest first. With history off the answer is
	// {"enabled":false,"events":[]} rather than an error, so the console
	// can show how to switch it on.
	mux.HandleFunc("GET "+routeEvents, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		q, err := parseEventsQuery(r.URL.Query())
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		view := be.ListEvents(r.Context(), q)
		if view.Events == nil {
			view.Events = []EventView{}
		}
		writeJSON(w, http.StatusOK, view)
	}))
	// One client's AP assignment history, folded from its events.
	mux.HandleFunc("GET "+routeClientHistory, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		view := be.GetClientHistory(r.Context(), mac)
		if view.Intervals == nil {
			view.Intervals = []AssignmentView{}
		}
		writeJSON(w, http.StatusOK, view)
	}))
	// Per-radio admin intent (channel/txpower): the admin-owned layer over
	// the device's radio_table echo (CONTEXT.md trust policy). PUT is
	// wholesale-replace for that radio; DELETE clears it entirely.
	mux.HandleFunc("GET /api/v1/devices/{mac}/radios", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		radios, err := be.ListDeviceRadios(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, radiosEnvelope{radios})
	}))
	mux.HandleFunc("PUT /api/v1/devices/{mac}/radios/{radio}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		radio := r.PathValue("radio")
		if msg := ValidateRadioName(radio); msg != "" {
			writeErr(w, http.StatusBadRequest, "invalid radio: "+msg)
			return
		}
		var up RadioIntentUpsert
		if err := readJSON(w, r, &up); err != nil {
			writeJSONDecodeError(w, err, "invalid JSON body: ")
			return
		}
		view, err := be.PutDeviceRadioIntent(r.Context(), mac, radio, up)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	}))
	mux.HandleFunc("DELETE /api/v1/devices/{mac}/radios/{radio}", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		radio := r.PathValue("radio")
		if msg := ValidateRadioName(radio); msg != "" {
			writeErr(w, http.StatusBadRequest, "invalid radio: "+msg)
			return
		}
		view, err := be.DeleteDeviceRadioIntent(r.Context(), mac, radio)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	}))
	mux.HandleFunc("GET /api/v1/pending", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, pendingEnvelope{be.ListPending(r.Context())})
	}))
	mux.HandleFunc("POST /api/v1/pending/{mac}/adopt", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		dv, err := be.AdoptPending(r.Context(), mac)
		if err != nil {
			// Metric semantics (DECIDED): openunifi_adopt_total and
			// openunifi_adopt_fail_total count state transitions observed
			// by the app poller ONLY (see internal/metrics and
			// internal/app PollOnce). This endpoint deliberately bumps
			// NEITHER: an endpoint-driven count would double-count real
			// transitions (the poller sees the same adopting→...→adopted
			// state changes moments later) and would let API error churn
			// masquerade as adoption outcomes. A "device not found" 404 is
			// a caller error (bad MAC, stale pending list), never an
			// adoption failure; a genuine backend 500 is logged and
			// returned, not counter-bumped.
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, dv)
	}))
	mux.HandleFunc("GET "+routeDeviceWireless, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		out, err := be.GetDeviceWireless(r.Context(), mac)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))
	mux.HandleFunc("PUT "+routeDeviceWireless, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		var env WlansEnvelope
		if err := readJSON(w, r, &env); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		for i := range env.Wlans {
			if msg := ValidateWlan(&env.Wlans[i]); msg != "" {
				writeErr(w, http.StatusBadRequest, "wlan["+strconv.Itoa(i)+"]: "+msg)
				return
			}
		}
		if err := be.PutDeviceWireless(r.Context(), mac, env); err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, env)
	}))
	mux.HandleFunc("POST "+routeDeviceWireless, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		var wlan Wlan
		if err := readJSON(w, r, &wlan); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		if msg := ValidateWlanName(wlan.Name); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		if msg := ValidateWlan(&wlan); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		out, err := be.CreateDeviceWlan(r.Context(), mac, wlan)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	}))
	mux.HandleFunc("GET "+routeDeviceWlanItem, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		name := r.PathValue("name")
		if msg := ValidateWlanName(name); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		out, err := be.GetDeviceWlan(r.Context(), mac, name)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))
	mux.HandleFunc("PUT "+routeDeviceWlanItem, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		name := r.PathValue("name")
		if msg := ValidateWlanName(name); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		var wlan Wlan
		if err := readJSON(w, r, &wlan); err != nil {
			writeJSONDecodeError(w, err, "")
			return
		}
		if wlan.Name != "" && wlan.Name != name {
			writeErr(w, http.StatusBadRequest, "name must match path")
			return
		}
		wlan.Name = name
		if msg := ValidateWlan(&wlan); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		out, err := be.UpdateDeviceWlan(r.Context(), mac, name, wlan)
		if err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))
	mux.HandleFunc("DELETE "+routeDeviceWlanItem, requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		mac, err := normalizeMAC(r.PathValue("mac"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid mac: "+err.Error())
			return
		}
		name := r.PathValue("name")
		if msg := ValidateWlanName(name); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		if err := be.DeleteDeviceWlan(r.Context(), mac, name); err != nil {
			handleBackendErr(w, lg, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "name": name})
	}))
	mux.HandleFunc("GET /api/v1/whoami", requireToken(cfg, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, whoAmI{
			Server:         "open-unifi",
			Version:        version,
			AuthConfigured: cfg.AdminToken != "",
		})
	}))

	// /metrics sits BEHIND the token when one is configured: the exposition
	// enumerates every tracked device by MAC, which is exactly the
	// reconnaissance data a MAC-spoofing attacker wants (unexpected 200 with
	// no credentials would leak the whole inventory). /healthz and /
	// (web console) remain the only open paths.
	mux.Handle("GET /metrics", requireToken(cfg, metrics.Handler().ServeHTTP))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// Root: embedded single-file web console. Any non-API path falls here
	// too (unknown /api/* paths below yield JSON 404 first).
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, apiPrefix) {
			writeErr(w, http.StatusNotFound, "no such endpoint")
			return
		}
		page(w, r)
	})

	// Console's committed build bundles; "/assets/" takes precedence over "/".
	mux.HandleFunc("GET /assets/", assets)

	// Instrument every response: pattern-based route label keeps MACs out
	// of the label space. The completion log rides the request context, so
	// the wrapped logger injects trace_id/span_id when tracing is on.
	// /metrics and /healthz are skipped (scrape noise).
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		mux.ServeHTTP(sw, r)
		if route := classifyRoute(r.Method, r.Pattern, r.URL.Path); route != "" {
			metrics.ObserveAPIRequest(sw.code, route)
		}
		if r.URL.Path != "/metrics" && r.URL.Path != "/healthz" {
			// Console dashboard polling (successful GETs) dominates request
			// volume; keep those at DEBUG so INFO stays signal-bearing.
			lvl := slog.LevelInfo
			if r.Method == http.MethodGet && sw.code/100 == 2 {
				lvl = slog.LevelDebug
			}
			lg.Log(r.Context(), lvl, "admin: request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.code,
				"duration_ms", float64(time.Since(start).Microseconds())/1000,
			)
		}
	})
}

// handleBackendErr maps well-known backend errors to response codes:
// any error satisfying errors.Is(err, ErrNotFound) — the bare sentinel or a
// wrapped one — becomes 404. The 404 body carries err.Error() because those
// messages are user-facing MAC context ("device not found: aa:bb:…") and
// harmless. Everything else becomes an OPAQUE 500: the body is a fixed
// string, never err.Error(), and the full error is logged server-side via
// lg instead — internal messages can contain paths, addresses and store
// internals and must not be serialized into an HTTP response.
func handleBackendErr(w http.ResponseWriter, lg *slog.Logger, err error) {
	if errors.Is(err, ErrConflict) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	// 400 Bad Request: the body decoded fine but the backend rejected it
	// semantically. Like the 409 arm above, these messages are
	// user-facing validation context (what is wrong and what is accepted)
	// and harmless to echo.
	if errors.Is(err, ErrInvalid) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if errors.Is(err, ErrNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	// 502 Bad Gateway: the controller acted as a client to the device over
	// SSH and that leg failed. Like the 404 above, the error text is
	// user-facing context (the SSH failure plus the device's own
	// mca-cli-op output; never credentials — the runner only ever handles
	// factory defaults); the whitelist promotion the push follows is
	// already committed, so the operator can simply click Adopt again.
	if errors.Is(err, ErrSetInformPushFailed) {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	lg.Error("admin api backend error", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

// statusWriter captures the response code for instrumentation.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
