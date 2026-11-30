// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	MaxUpdateBytes   = 1024 * 1024
	MaxWait          = 5 * time.Minute
	MaxWaiters       = 64
	maxMetadataBytes = 24 * 1024 * 1024
)

var attributeKey = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
var ErrClosed = errors.New("metadata service is closed")

// Update is an atomic patch. A null attribute value deletes that key; omitted
// keys are retained. A non-nil Tags replaces the complete tag list.
type Update struct {
	InstanceAttributes map[string]*string `json:"instance_attributes,omitempty"`
	ProjectAttributes  map[string]*string `json:"project_attributes,omitempty"`
	Tags               *[]string          `json:"tags,omitempty"`
}

func DecodeUpdate(r io.Reader) (Update, error) {
	var update Update
	data, err := io.ReadAll(io.LimitReader(r, MaxUpdateBytes+1))
	if err != nil {
		return update, err
	}
	if len(data) > MaxUpdateBytes {
		return update, errors.New("metadata update exceeds 1 MiB")
	}
	if !utf8.Valid(data) || len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' {
		return update, errors.New("metadata update must be a UTF-8 JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&update); err != nil {
		return Update{}, errors.New("invalid metadata update JSON or unknown field")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return Update{}, errors.New("metadata update must contain one JSON object")
	}
	if err := validateUpdate(update); err != nil {
		return Update{}, err
	}
	return update, nil
}

func validateUpdate(u Update) error {
	size := 0
	for _, patch := range []map[string]*string{u.InstanceAttributes, u.ProjectAttributes} {
		if len(patch) > 128 {
			return errors.New("metadata update exceeds 128 attributes per scope")
		}
		for key, value := range patch {
			if !attributeKey.MatchString(key) {
				return errors.New("attribute keys must use 1 to 128 letters, digits, underscores or hyphens")
			}
			size += len(key)
			if value != nil {
				if !utf8.ValidString(*value) {
					return errors.New("attribute values must be UTF-8")
				}
				size += len(*value)
			}
		}
	}
	if u.Tags != nil {
		if len(*u.Tags) > 64 {
			return errors.New("metadata supports at most 64 tags")
		}
		seen := map[string]bool{}
		for _, tag := range *u.Tags {
			if !resourceName.MatchString(tag) || seen[tag] {
				return errors.New("tags must be distinct lowercase resource names of at most 63 characters")
			}
			seen[tag] = true
			size += len(tag)
		}
	}
	if size > MaxUpdateBytes {
		return errors.New("metadata update exceeds 1 MiB")
	}
	return nil
}

func patchAttributes(current attributes, patch map[string]*string) attributes {
	next := maps.Clone(current)
	for key, value := range patch {
		if value == nil {
			delete(next, key)
		} else {
			next[key] = *value
		}
	}
	return next
}
func attributeBytes(attr attributes) int {
	size := 0
	for k, v := range attr {
		size += len(k) + len(v)
	}
	return size
}

// Apply publishes all changes together and wakes readers only after commit.
// Provider-issued credentials and instance/network identity have no writable fields.
func (s *Service) Apply(u Update) (bool, error) {
	if err := validateUpdate(u); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, ErrClosed
	}
	if s.freezeStartupScript {
		for _, scope := range []map[string]*string{u.InstanceAttributes, u.ProjectAttributes} {
			for _, key := range []string{"startup-script", "startup-script-url"} {
				if _, exists := scope[key]; exists {
					return false, errors.New("startup script attributes are fixed during startup-script verification")
				}
			}
		}
	}
	instance := s.root["instance"].(directory)
	project := s.root["project"].(directory)
	oldInstance := instance["attributes"].(attributes)
	oldProject := project["attributes"].(attributes)
	nextInstance := patchAttributes(oldInstance, u.InstanceAttributes)
	nextProject := patchAttributes(oldProject, u.ProjectAttributes)
	tags := instance["tags"].([]string)
	if u.Tags != nil {
		tags = append([]string{}, (*u.Tags)...)
	}
	if len(nextInstance) > 128 || len(nextProject) > 128 || attributeBytes(nextInstance)+attributeBytes(nextProject) > maxMetadataBytes {
		return false, errors.New("result exceeds metadata attribute count or 24 MiB capacity")
	}
	changed := !maps.Equal(oldInstance, nextInstance) || !maps.Equal(oldProject, nextProject) || !slices.Equal(instance["tags"].([]string), tags)
	if !changed {
		return false, nil
	}
	instance["attributes"], project["attributes"], instance["tags"] = nextInstance, nextProject, tags
	s.updates++
	close(s.changed)
	s.changed = make(chan struct{})
	return true, nil
}

type Status struct {
	Updates uint64 `json:"updates"`
	Waiters int    `json:"waiters"`
}

func (s *Service) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Status{Updates: s.updates, Waiters: s.waiters}
}

// Close wakes every waiter. HTTP owners still close and join their connections
// before closing the trace writer.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.changed)
	}
	return nil
}
