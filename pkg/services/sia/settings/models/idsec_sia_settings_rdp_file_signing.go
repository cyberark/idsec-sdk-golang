package models

// IdsecSIASettingsRdpFileSigningCertificateMetadata represents the details of the PFX certificate used for RDP file signing.
//
// The service fills these details in from the certificate stored in the ADB secrets service. They are returned when
// retrieving the setting, and are ignored when sent in a request.
type IdsecSIASettingsRdpFileSigningCertificateMetadata struct {
	Name       string `json:"name,omitempty" mapstructure:"name,omitempty" flag:"name" desc:"The display name of the certificate."`
	Thumbprint string `json:"thumbprint,omitempty" mapstructure:"thumbprint,omitempty" flag:"thumbprint" desc:"The thumbprint (SHA-1 fingerprint) of the certificate."`
	ValidFrom  string `json:"valid_from,omitempty" mapstructure:"valid_from,omitempty" flag:"valid-from" desc:"The start of the certificate validity period."`
	ValidTo    string `json:"valid_to,omitempty" mapstructure:"valid_to,omitempty" flag:"valid-to" desc:"The end of the certificate validity period."`
	UploadedBy string `json:"uploaded_by,omitempty" mapstructure:"uploaded_by,omitempty" flag:"uploaded-by" desc:"The user who uploaded the certificate."`
}

// IdsecSIASettingsRdpFileSigning represents the RDP file signing configuration for SIA settings.
//
// This model contains configuration options for Remote Desktop Protocol (RDP) file signing
// in the Idsec SIA service. It defines the setting for enabling/disabling the feature.
// The PFX certificate secret used for signing RDP files is linked by the service when the
// certificate is stored, so the secret ID and the certificate metadata are read-only: they
// are returned when retrieving the setting, and are ignored when sent in a request.
type IdsecSIASettingsRdpFileSigning struct {
	Enabled             *bool                                              `json:"enabled,omitempty" mapstructure:"enabled,omitempty" flag:"enabled" desc:"Choose to enable or disable RDP file signing feature."`
	PfxSecretId         *string                                            `json:"pfx_secret_id,omitempty" mapstructure:"pfx_secret_id,omitempty" flag:"pfx-secret-id" desc:"Read-only. Secret ID of the uploaded PFX certificate stored in ADB secrets service. It is set by the service, and a value sent in a request is ignored."`
	CertificateMetadata *IdsecSIASettingsRdpFileSigningCertificateMetadata `json:"certificate_metadata,omitempty" mapstructure:"certificate_metadata,omitempty" flag:"certificate-metadata" desc:"Read-only. Details of the uploaded PFX certificate. They are set by the service, and a value sent in a request is ignored."`
}
