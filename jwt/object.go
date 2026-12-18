package jwt

import "sort"

// Object is a JSON object that preserves key insertion order, mirroring a
// Python dict. It is used for JWT headers and claims so that deterministic
// tokens match the Python reference byte for byte.
type Object struct {
	keys []string
	vals map[string]any
}

// Item is a key/value pair from an Object.
type Item struct {
	Key   string
	Value any
}

// NewObject returns an empty ordered object.
func NewObject() *Object {
	return &Object{vals: map[string]any{}}
}

// ObjectOf builds an Object from alternating key (string) and value arguments.
func ObjectOf(keyValues ...any) *Object {
	o := &Object{vals: map[string]any{}}
	for i := 0; i+1 < len(keyValues); i += 2 {
		key, ok := keyValues[i].(string)
		if !ok {
			continue
		}
		o.Set(key, keyValues[i+1])
	}
	return o
}

func (o *Object) ensure() {
	if o.vals == nil {
		o.vals = map[string]any{}
	}
}

// Set inserts or replaces key and returns o for chaining. Existing keys keep
// their original position.
func (o *Object) Set(key string, value any) *Object {
	o.ensure()
	if _, exists := o.vals[key]; !exists {
		o.keys = append(o.keys, key)
	}
	o.vals[key] = value
	return o
}

// SetDefault inserts key only when it is absent and reports whether it was
// inserted (like Python dict.setdefault with its return value discarded).
func (o *Object) SetDefault(key string, value any) bool {
	o.ensure()
	if _, exists := o.vals[key]; exists {
		return false
	}
	o.keys = append(o.keys, key)
	o.vals[key] = value
	return true
}

// Get retrieves a value and whether the key is present.
func (o *Object) Get(key string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.vals[key]
	return v, ok
}

// GetString retrieves a string value.
func (o *Object) GetString(key string) (string, bool) {
	v, ok := o.Get(key)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// Has reports whether key is present.
func (o *Object) Has(key string) bool {
	if o == nil {
		return false
	}
	_, ok := o.vals[key]
	return ok
}

// Delete removes key, reporting whether it was present.
func (o *Object) Delete(key string) bool {
	if o == nil || o.vals == nil {
		return false
	}
	if _, ok := o.vals[key]; !ok {
		return false
	}
	delete(o.vals, key)
	for i, k := range o.keys {
		if k == key {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
	return true
}

// Keys returns the keys in insertion order.
func (o *Object) Keys() []string {
	if o == nil {
		return nil
	}
	return append([]string(nil), o.keys...)
}

// Items returns key/value pairs in insertion order.
func (o *Object) Items() []Item {
	if o == nil {
		return nil
	}
	out := make([]Item, 0, len(o.keys))
	for _, k := range o.keys {
		out = append(out, Item{Key: k, Value: o.vals[k]})
	}
	return out
}

// Values returns values in insertion order.
func (o *Object) Values() []any {
	if o == nil {
		return nil
	}
	out := make([]any, 0, len(o.keys))
	for _, k := range o.keys {
		out = append(out, o.vals[k])
	}
	return out
}

// Len returns the number of keys.
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

// Clone returns a shallow copy preserving order.
func (o *Object) Clone() *Object {
	out := NewObject()
	if o == nil {
		return out
	}
	for _, k := range o.keys {
		out.Set(k, o.vals[k])
	}
	return out
}

// ToMap converts to a plain map (key order is not preserved by Go maps).
func (o *Object) ToMap() map[string]any {
	out := make(map[string]any)
	if o == nil {
		return out
	}
	for _, k := range o.keys {
		out[k] = o.vals[k]
	}
	return out
}

// ObjectFromMap converts a map into an ordered Object with keys sorted for
// deterministic output. Use Object/Set when insertion order matters.
func ObjectFromMap(m map[string]any) *Object {
	out := NewObject()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out.Set(k, m[k])
	}
	return out
}

// toStringObject converts supported payload/claims inputs to *Object.
func toObject(value any) (*Object, bool) {
	switch v := value.(type) {
	case *Object:
		if v == nil {
			return NewObject(), true
		}
		return v, true
	case Object:
		return v.Clone(), true
	case map[string]any:
		return ObjectFromMap(v), true
	default:
		return nil, false
	}
}
