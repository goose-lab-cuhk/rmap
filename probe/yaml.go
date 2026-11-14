package probe

// Schema for the YAML files produced by the probegrammar project.
//
// Reference: probegrammar/probes/*.yaml (40 files, ~430 probes).
//
// All fields are reflected here verbatim from observed YAMLs; optional
// fields use pointers so we can distinguish "absent" from "zero value."
// Stage 1 of proberunner only acts on `Action.Modify` for header fields
// (target = "tcp.flags", "tcp.ack", "ip.tos", etc.). Other action verbs
// (`corrupt`, `drop`, `duplicate`, `insert`, `split`, and the `option`
// variant of `modify`) parse into these structs but are not yet
// dispatched to the wire by the interpreter — they will be handled in
// subsequent stages.

// ProbeFile is the top-level shape of one probegrammar YAML file.
type ProbeFile struct {
	Family           string  `yaml:"family"`
	Name             string  `yaml:"name"`
	Region           string  `yaml:"region"`
	Hypothesis       string  `yaml:"hypothesis"`
	GeneratedAt      string  `yaml:"generated_at,omitempty"`
	GeneratorVersion string  `yaml:"generator_version,omitempty"`
	Auxiliary        *bool   `yaml:"auxiliary,omitempty"`
	Probes           []Probe `yaml:"probes"`
}

// Probe is one probe entry inside ProbeFile.Probes.
type Probe struct {
	ID            string        `yaml:"id"`
	Description   string        `yaml:"description,omitempty"`
	Skeleton      string        `yaml:"skeleton"`
	Actions       []Action      `yaml:"actions"`
	ResponseClass ResponseClass `yaml:"response_class"`
}

// Action is one entry in Probe.Actions. The active fields depend on the
// `action:` verb. Six distinct verbs observed: modify, corrupt, drop,
// duplicate, insert, split.
type Action struct {
	Action      string     `yaml:"action"`
	Target      string     `yaml:"target,omitempty"`
	Value       *int64     `yaml:"value,omitempty"`
	Option      *Option    `yaml:"option,omitempty"`
	OptionRef   *OptionRef `yaml:"option_ref,omitempty"`
	PayloadSize *int       `yaml:"payload_size,omitempty"`
	PayloadData string     `yaml:"payload_data,omitempty"` // hex string

	// SPLIT / fragment-level operations (F5.*)
	Fragments     *int   `yaml:"fragments,omitempty"`
	FirstSize     *int   `yaml:"first_size,omitempty"`
	Alignment     string `yaml:"alignment,omitempty"`
	DeliveryOrder string `yaml:"delivery_order,omitempty"`

	// OVERLAP (F6.*)
	Geometry  string `yaml:"geometry,omitempty"`
	Signaling string `yaml:"signaling,omitempty"`

	// REORDER
	Order []int `yaml:"order,omitempty"`

	Note string `yaml:"note,omitempty"`
}

// Option describes a TCP or IP option carried inside a `modify` action
// when the action targets an option rather than a direct header field.
type Option struct {
	Layer        string `yaml:"layer"`
	Kind         int    `yaml:"kind"`
	Length       *int   `yaml:"length,omitempty"`
	Pointer      *int   `yaml:"pointer,omitempty"`
	Data         string `yaml:"data,omitempty"`
	SlotType     string `yaml:"slot_type,omitempty"`
	BytesPerSlot *int   `yaml:"bytes_per_slot,omitempty"`
	SlotCount    *int   `yaml:"slot_count,omitempty"`
	Oflw         *int   `yaml:"oflw,omitempty"`
	Flag         *int   `yaml:"flag,omitempty"`
	// SlotFill, when "dst", tells the builder to overwrite the slot data
	// with the destination (target) IP at send time. Used by the
	// self-route probes (a source route whose only hop is the target
	// itself): the corpus can't hard-code a per-target address, so the
	// slot carries a placeholder here and is filled with opts.Dst when the
	// packet is built.
	SlotFill string `yaml:"slot_fill,omitempty"`
}

// OptionRef points at a previously-inserted option by kind. Used by
// `drop` and `duplicate` actions.
type OptionRef struct {
	Kind  int    `yaml:"kind"`
	Layer string `yaml:"layer,omitempty"`
}

// ResponseClass is the human-readable categorisation of the expected
// answer at a closed port.
type ResponseClass struct {
	Positive string `yaml:"positive"`
	Negative string `yaml:"negative"`
}
