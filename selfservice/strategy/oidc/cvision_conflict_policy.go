// Copyright © 2026 Cancilico GmbH
// SPDX-License-Identifier: Apache-2.0

package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/ory/kratos/identity"
	"github.com/ory/x/sqlxx"
)

const (
	cvisionPolicyEnabledEnv = "CVISION_KRATOS_LINK_POLICY_ENABLED"
	cvisionPolicyURLEnv     = "CVISION_KRATOS_LINK_DECISION_URL"
	cvisionPolicyTokenEnv   = "CVISION_KRATOS_LINK_POLICY_TOKEN"
	cvisionGrantMetadataKey = "cvision_google_link_grant"
	cvisionPolicyTimeout    = 5 * time.Second
	cvisionMaxResponseBytes = 16 << 10
)

type cvisionPolicyConfig struct {
	url   string
	token string
}

type cvisionHTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type cvisionDecisionRequest struct {
	Provider      string          `json:"provider"`
	IdentityID    string          `json:"identity_id"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
	Grant         json.RawMessage `json:"grant"`
}

type cvisionDecisionResponse struct {
	Action           string `json:"action"`
	TargetIdentityID string `json:"target_identity_id"`
}

func cvisionPolicyConfigFromEnvironment() (*cvisionPolicyConfig, error) {
	if os.Getenv(cvisionPolicyEnabledEnv) != "true" {
		return nil, nil
	}
	endpoint := strings.TrimSpace(os.Getenv(cvisionPolicyURLEnv))
	token := strings.TrimSpace(os.Getenv(cvisionPolicyTokenEnv))
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("%s must be an absolute HTTPS URL", cvisionPolicyURLEnv)
	}
	if token == "" {
		return nil, fmt.Errorf("%s must not be empty", cvisionPolicyTokenEnv)
	}
	return &cvisionPolicyConfig{url: endpoint, token: token}, nil
}

// CVisionConflictingIdentityPolicyFromEnvironment creates the optional,
// fail-closed Cancilico account-linking policy. A nil policy preserves the
// upstream Kratos confirmation behavior.
func CVisionConflictingIdentityPolicyFromEnvironment(d Dependencies) ConflictingIdentityPolicy {
	config, err := cvisionPolicyConfigFromEnvironment()
	if err != nil {
		d.Logger().WithError(err).Error("Cancilico OIDC account-linking policy is misconfigured; automatic linking is disabled")
		return nil
	}
	if config == nil {
		return nil
	}

	return func(ctx context.Context, existingIdentity, _ *identity.Identity, provider Provider, claims *Claims) ConflictingIdentityVerdict {
		providerConfig := provider.Config()
		if providerConfig == nil || providerConfig.ID != "google" || providerConfig.Provider != "google" {
			return ConflictingIdentityVerdictReject
		}
		verdict, err := cvisionConflictDecision(ctx, d.HTTPClient(ctx).StandardClient(), config, existingIdentity, providerConfig.ID, claims)
		if err != nil {
			d.Logger().WithError(err).WithField("identity_id", existingIdentity.ID).Warn("Cancilico OIDC account-linking policy rejected automatic linking")
			return ConflictingIdentityVerdictReject
		}
		return verdict
	}
}

func cvisionConflictDecision(ctx context.Context, client cvisionHTTPDoer, config *cvisionPolicyConfig, existingIdentity *identity.Identity, providerID string, claims *Claims) (ConflictingIdentityVerdict, error) {
	if client == nil || config == nil || existingIdentity == nil || claims == nil {
		return ConflictingIdentityVerdictReject, nil
	}
	if providerID != "google" || !bool(claims.EmailVerified) || existingIdentity.SchemaID == "service" {
		return ConflictingIdentityVerdictReject, nil
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" || !strings.EqualFold(strings.TrimSpace(gjson.GetBytes(existingIdentity.Traits, "email").String()), email) {
		return ConflictingIdentityVerdictReject, nil
	}
	grant := gjson.GetBytes(existingIdentity.MetadataAdmin, cvisionGrantMetadataKey)
	if !grant.IsObject() {
		return ConflictingIdentityVerdictReject, nil
	}

	payload, err := json.Marshal(cvisionDecisionRequest{
		Provider:      providerID,
		IdentityID:    existingIdentity.ID.String(),
		Email:         email,
		EmailVerified: true,
		Grant:         json.RawMessage(grant.Raw),
	})
	if err != nil {
		return ConflictingIdentityVerdictReject, err
	}
	requestContext, cancel := context.WithTimeout(ctx, cvisionPolicyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(requestContext, http.MethodPost, config.url, bytes.NewReader(payload))
	if err != nil {
		return ConflictingIdentityVerdictReject, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kratos-Link-Policy-Token", config.token)
	response, err := client.Do(req)
	if err != nil {
		return ConflictingIdentityVerdictReject, err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, cvisionMaxResponseBytes))
		return ConflictingIdentityVerdictReject, fmt.Errorf("link policy returned HTTP %d", response.StatusCode)
	}
	var decision cvisionDecisionResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, cvisionMaxResponseBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decision); err != nil {
		return ConflictingIdentityVerdictReject, err
	}
	if decision.Action != "merge" || decision.TargetIdentityID != existingIdentity.ID.String() {
		return ConflictingIdentityVerdictReject, nil
	}

	updatedMetadata, err := sjson.DeleteBytes(existingIdentity.MetadataAdmin, cvisionGrantMetadataKey)
	if err != nil {
		return ConflictingIdentityVerdictReject, err
	}
	verifiedAddress := false
	verifiedAt := sqlxx.NullTime(time.Now().UTC().Round(time.Second))
	for index := range existingIdentity.VerifiableAddresses {
		address := &existingIdentity.VerifiableAddresses[index]
		if address.Via == identity.AddressTypeEmail && strings.EqualFold(strings.TrimSpace(address.Value), email) {
			address.Verified = true
			address.Status = identity.VerifiableAddressStatusCompleted
			address.VerifiedAt = &verifiedAt
			verifiedAddress = true
		}
	}
	if !verifiedAddress {
		return ConflictingIdentityVerdictReject, fmt.Errorf("matching verifiable email address is missing")
	}
	existingIdentity.MetadataAdmin = updatedMetadata
	return ConflictingIdentityVerdictMerge, nil
}
