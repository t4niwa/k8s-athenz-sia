// Copyright 2026 The Athenz Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certificate

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/AthenZ/k8s-athenz-sia/v3/pkg/config"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// awsAttestationData contains the fields expected by InstanceAWSProvider.
type awsAttestationData struct {
	Role   string `json:"role"`
	Access string `json:"access"`
	Secret string `json:"secret"`
	Token  string `json:"token"`
}

type awsAttestor struct {
	credentials aws.CredentialsProvider
	role        string
	sts         *sts.Client
	audience    string
}

func newAWSAttestor(ctx context.Context, idCfg *config.IdentityConfig) (*awsAttestor, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(idCfg.AWSRegion))
	if err != nil {
		return nil, fmt.Errorf("unable to load AWS configuration; check the workload credential provider and region")
	}
	return awsAttestorFromConfig(cfg, idCfg), nil
}

func awsAttestorFromConfig(cfg aws.Config, idCfg *config.IdentityConfig) *awsAttestor {
	provider := cfg.Credentials
	if idCfg.AWSRoleARN != "" {
		provider = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), idCfg.AWSRoleARN,
			func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = idCfg.PodUID }),
			func(o *aws.CredentialsCacheOptions) { o.ExpiryWindow = time.Minute })
	}
	identity := idCfg.ServiceCert.Provider()
	a := &awsAttestor{credentials: provider, role: identity.AthenzDomainName + "." + identity.AthenzServiceName}
	if idCfg.AttestationType == config.AWSWebIdentity {
		cfg.Credentials = provider
		a.sts = sts.NewFromConfig(cfg)
		a.audience = idCfg.AWSWebIdentityAudience
	}
	return a
}

func (a *awsAttestor) data(ctx context.Context) (string, error) {
	if a.sts != nil {
		return a.webIdentityData(ctx)
	}
	if a.credentials == nil {
		return "", fmt.Errorf("AWS credentials are unavailable; configure the workload IAM role")
	}
	creds, err := a.credentials.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("unable to retrieve AWS temporary credentials; check the workload IAM role and STS access")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" || creds.SessionToken == "" {
		return "", fmt.Errorf("AWS attestation requires temporary credentials including a session token")
	}
	if creds.CanExpire && !creds.Expires.After(time.Now()) {
		return "", fmt.Errorf("AWS temporary credentials have expired; check the workload credential provider")
	}
	data, err := json.Marshal(awsAttestationData{Role: a.role, Access: creds.AccessKeyID, Secret: creds.SecretAccessKey, Token: creds.SessionToken})
	if err != nil {
		return "", fmt.Errorf("unable to encode AWS attestation data")
	}
	return string(data), nil
}

func (a *awsAttestor) webIdentityData(ctx context.Context) (string, error) {
	out, err := a.sts.GetWebIdentityToken(ctx, &sts.GetWebIdentityTokenInput{
		Audience:         []string{a.audience},
		SigningAlgorithm: aws.String("RS256"),
		DurationSeconds:  aws.Int32(60),
	})
	if err != nil {
		return "", fmt.Errorf("STS GetWebIdentityToken failed; check outbound identity federation, IAM permissions and audience")
	}
	if aws.ToString(out.WebIdentityToken) == "" {
		return "", fmt.Errorf("STS GetWebIdentityToken returned an empty token")
	}
	data, err := json.Marshal(struct {
		Role          string `json:"role"`
		CommonName    string `json:"commonName"`
		IdentityToken string `json:"identityToken"`
	}{a.role, a.role, *out.WebIdentityToken})
	if err != nil {
		return "", fmt.Errorf("unable to encode AWS web identity attestation")
	}
	return string(data), nil
}
