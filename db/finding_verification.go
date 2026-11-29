package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// SetFindingEvidenceQuotes stores the reporter's evidence quotes on the finding as
// a JSON array string (S1 persistence for the active verifier). quotesJSON must be
// a JSON array of strings, or "" for none.
func (d *DB) SetFindingEvidenceQuotes(findingID int64, quotesJSON string) error {
	if quotesJSON == "" {
		quotesJSON = "[]"
	}
	if !json.Valid([]byte(quotesJSON)) {
		return fmt.Errorf("evidence_quotes is not valid JSON")
	}
	res, err := d.Exec(`UPDATE findings SET evidence_quotes=$2 WHERE id=$1`, findingID, quotesJSON)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// GetFindingEvidenceQuotes reads the stored evidence quotes for a finding. An empty
// or absent value yields an empty slice (never an error).
func (d *DB) GetFindingEvidenceQuotes(findingID int64) ([]string, error) {
	var raw string
	if err := d.QueryRow(`SELECT COALESCE(evidence_quotes,'') FROM findings WHERE id=$1`, findingID).Scan(&raw); err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("decode evidence_quotes: %w", err)
	}
	return out, nil
}

// SetFindingClassification stores the CVSS v3.1 base vector/score and the CWE id
// on the standalone findings row (#6, bounty-grade reporting). The score is
// validated to the 0-10 CVSS range; empty vector/cwe are allowed (optional).
func (d *DB) SetFindingClassification(findingID int64, cvssVector string, cvssScore float64, cwe string) error {
	if cvssScore < 0 || cvssScore > 10 {
		return fmt.Errorf("invalid cvss_score %v (want 0-10)", cvssScore)
	}
	res, err := d.Exec(`UPDATE findings SET cvss_vector=$2, cvss_score=$3, cwe=$4 WHERE id=$1`,
		findingID, strings.TrimSpace(cvssVector), cvssScore, strings.TrimSpace(cwe))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}
