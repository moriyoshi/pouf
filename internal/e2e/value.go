// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"

	"go.starlark.net/starlark"
)

// toStar converts a decoded JSON value (or common Go values) to Starlark.
// Integral numbers become ints so that "code" and counters compare as ints.
func toStar(v any) starlark.Value {
	switch t := v.(type) {
	case nil:
		return starlark.None
	case string:
		return starlark.String(t)
	case bool:
		return starlark.Bool(t)
	case int:
		return starlark.MakeInt(t)
	case int64:
		return starlark.MakeInt64(t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return starlark.MakeInt64(i)
		}
		f, _ := t.Float64()
		return starlark.Float(f)
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return starlark.MakeInt64(int64(t))
		}
		return starlark.Float(t)
	case []string:
		elems := make([]starlark.Value, len(t))
		for i, s := range t {
			elems[i] = starlark.String(s)
		}
		return starlark.NewList(elems)
	case []any:
		elems := make([]starlark.Value, len(t))
		for i, e := range t {
			elems[i] = toStar(e)
		}
		return starlark.NewList(elems)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		d := starlark.NewDict(len(t))
		for _, k := range keys {
			_ = d.SetKey(starlark.String(k), toStar(t[k]))
		}
		return d
	default:
		return starlark.String(fmt.Sprintf("%v", t))
	}
}

// jsonToStar decodes JSON text into a Starlark value.
func jsonToStar(data []byte) (starlark.Value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return toStar(v), nil
}

// marshalToStar converts any JSON-marshalable Go value to Starlark.
func marshalToStar(v any) (starlark.Value, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jsonToStar(data)
}

// strSlice extracts a []string from a Starlark list or tuple; None is empty.
func strSlice(what string, v starlark.Value) ([]string, error) {
	if v == nil || v == starlark.None {
		return nil, nil
	}
	if _, isString := v.(starlark.String); isString {
		return nil, fmt.Errorf("%s: expected a list of strings, got a string (use [%s])", what, v.String())
	}
	iter, ok := v.(starlark.Iterable)
	if !ok {
		return nil, fmt.Errorf("%s: expected a list of strings, got %s", what, v.Type())
	}
	var out []string
	it := iter.Iterate()
	defer it.Done()
	var x starlark.Value
	for it.Next(&x) {
		s, ok := starlark.AsString(x)
		if !ok {
			return nil, fmt.Errorf("%s: expected string elements, got %s", what, x.Type())
		}
		out = append(out, s)
	}
	return out, nil
}

// userValue supplies the boilerplate of an unhashable, non-freezable
// Starlark value; embed it next to Type, String, Attr and AttrNames.
type userValue struct{ typ string }

func (userValue) Freeze()                 {}
func (userValue) Truth() starlark.Bool    { return true }
func (u userValue) Hash() (uint32, error) { return 0, fmt.Errorf("unhashable type: %s", u.typ) }
func (u userValue) Type() string          { return u.typ }
