package lab.gate

import rego.v1

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "alice",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "alice",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "alice",
	"predicate": {"critical": 0, "high": 2},
}

# --- allow ---

test_allow_dev if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_staging if {
	allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

# --- deny: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

# --- deny: signature not verified ---

test_deny_signature_not_verified if {
	deny["build-identity: commit signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "alice",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

# --- deny: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "alice",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

# --- deny: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

# --- deny: tests failed ---

test_deny_tests_failed if {
	deny["unit-test: tests failed"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "alice",
			"predicate": {"failed": 3},
		}],
	}
}

# --- deny: no security-scan for STAGING ---

test_deny_staging_no_scan if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- deny: critical findings for STAGING ---

test_deny_staging_critical if {
	deny["security-scan: critical vulnerabilities found"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "alice",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

# --- security-scan rule does NOT apply to DEV ---

test_no_deny_dev_missing_scan if {
	not deny["no verified security-scan evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}
