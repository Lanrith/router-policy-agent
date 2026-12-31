//! Read-only LDAP adapter. Only the configured IP is contacted, using
//! the configured TLS name. Referrals are never followed.
mod mapping;
mod search;

use crate::{
    digest,
    directory::{Error, Records, Snapshot},
    identifier,
};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, StdStream};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use zeroize::Zeroizing;

pub use mapping::{Attribute, Mapping, SearchBase, SearchScope};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Authentik,
    MicrosoftAd,
    SambaAd,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tls {
    Ldaps,
    StartTls,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema: u8,
    pub issuer: String,
    pub provider: Provider,
    pub endpoint: SocketAddr,
    pub server_name: String,
    pub transport: Tls,
    pub bind_dn: String,
    pub mapping: Mapping,
    /// Zero selects an ordinary, complete search.
    pub page_size: u16,
    pub timeout_ms: u64,
    /// Time to deduct for measured provider replication delay.
    pub replica_lag_ms: u64,
    /// An owner qualification record for ACL and deletion visibility.
    pub qualification: String,
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema != 1
            || self.endpoint.port() == 0
            || self.endpoint.ip().is_unspecified()
            || self.endpoint.ip().is_multicast()
            || ServerName::try_from(self.server_name.as_str()).is_err()
            || (self.server_name.parse::<std::net::IpAddr>().is_err()
                && !self
                    .server_name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.')))
            || !identifier(&self.bind_dn)
            || !identifier(&self.issuer)
            || !identifier(&self.qualification)
            || self.page_size > 1000
            || !(1..=10_000).contains(&self.timeout_ms)
            || self.replica_lag_ms > 86_400_000
        {
            return Err(Error::Schema);
        }
        self.mapping.validate(self.provider)
    }

    pub fn authority(&self) -> Result<String, Error> {
        // Changing the server, provider or mapping requires an explicit
        // rebootstrap. Credential and certificate rotations are independent.
        // Map keys are sorted recursively for cross-language profile checks.
        let identity = serde_json::to_value(self).map_err(|_| Error::Schema)?;
        Ok(digest(
            &serde_json::to_vec(&identity).map_err(|_| Error::Schema)?,
        ))
    }

    async fn read_records(&self, ldap: &mut Ldap) -> Result<Records, Error> {
        let devices = self.mapping.devices(ldap, self.page_size).await?;
        let groups = self.mapping.groups(ldap, self.page_size).await?;
        self.mapping.normalize(self.provider, devices, groups)
    }

    async fn revision(&self, ldap: &mut Ldap) -> Result<Option<u64>, Error> {
        if self.provider == Provider::Authentik {
            return Ok(None);
        }
        let record = search::base(
            ldap,
            "",
            vec!["dnsHostName".into(), "highestCommittedUSN".into()],
        )
        .await?;
        if !record
            .text("dnsHostName")?
            .eq_ignore_ascii_case(&self.server_name)
        {
            return Err(Error::Revision);
        }
        Ok(Some(
            record
                .text("highestCommittedUSN")?
                .parse()
                .map_err(|_| Error::Revision)?,
        ))
    }

    async fn snapshot(&self, ldap: &mut Ldap, started_ms: u64) -> Result<Snapshot, Error> {
        let revision = self.revision(ldap).await?;
        let records = self.read_records(ldap).await?;
        if let Some(before) = revision {
            if self.revision(ldap).await? != Some(before) {
                return Err(Error::Revision);
            }
        } else if self.read_records(ldap).await? != records {
            return Err(Error::Revision);
        }
        Snapshot::complete(
            self.issuer.clone(),
            started_ms,
            self.authority()?,
            revision,
            records,
        )
    }

    pub async fn read(
        &self,
        now_ms: u64,
        ca_pem: &[u8],
        password: Zeroizing<String>,
    ) -> Result<Snapshot, Error> {
        self.validate()?;
        if password.is_empty()
            || password.len() > 4096
            || password.contains('\0')
            || ca_pem.len() > 1024 * 1024
        {
            return Err(Error::Credentials);
        }
        let started_ms = now_ms
            .checked_sub(self.replica_lag_ms)
            .ok_or(Error::Revision)?;
        let deadline = Duration::from_millis(self.timeout_ms);
        timeout(deadline, async {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca_pem) {
                roots
                    .add(cert.map_err(|_| Error::Tls)?)
                    .map_err(|_| Error::Tls)?;
            }
            if roots.is_empty() {
                return Err(Error::Tls);
            }
            let tls = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let stream = TcpStream::connect(self.endpoint)
                .await
                .map_err(|_| Error::Tls)?;
            let settings = LdapConnSettings::new()
                .set_conn_timeout(deadline)
                .set_std_stream(StdStream::Tcp(stream.into_std().map_err(|_| Error::Tls)?))
                .set_config(Arc::new(tls))
                .set_starttls(self.transport == Tls::StartTls);
            let scheme = if self.transport == Tls::StartTls {
                "ldap"
            } else {
                "ldaps"
            };
            let uri = format!("{scheme}://{}:{}", self.server_name, self.endpoint.port());
            let (connection, mut ldap) = LdapConnAsync::with_settings(settings, &uri)
                .await
                .map_err(|_| Error::Tls)?;
            // Abort the transport as well on timeout, parse failure or cancellation.
            let mut driver = tokio::task::JoinSet::new();
            driver.spawn(connection.drive());
            let bind = ldap
                .simple_bind(&self.bind_dn, &password)
                .await
                .map_err(|_| Error::Bind)?;
            drop(password);
            if bind.rc != 0 || !bind.refs.is_empty() || bind.ctrls.iter().any(|c| c.1.crit) {
                return Err(Error::Bind);
            }
            let snapshot = self.snapshot(&mut ldap, started_ms).await?;
            ldap.unbind().await.map_err(|_| Error::Incomplete)?;
            Ok(snapshot)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}
