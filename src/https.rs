use crate::cli::HttpsArgs;
use crate::util::round2;
use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

#[derive(Debug, Serialize, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub valid_from: String,
    pub valid_until: String,
    /// 距离证书过期还有多少天；已过期为负数
    pub days_remaining: i64,
    pub dns_names: Vec<String>,
    pub serial: String,
}

#[derive(Debug, Serialize)]
pub struct HttpsResult {
    pub url: String,
    pub final_url: Option<String>,
    pub status: Option<u16>,
    pub http_version: Option<String>,
    pub total_ms: f64,
    pub tls_verified: Option<bool>,
    pub tls_error: Option<String>,
    pub handshake_ms: Option<f64>,
    pub cert: Option<CertInfo>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
struct TlsProbe {
    verified: bool,
    verify_error: Option<String>,
    handshake_ms: f64,
    cert: Option<CertInfo>,
}

pub async fn run(args: &HttpsArgs) -> Result<u8> {
    let result = probe(&args.target, args.timeout_ms).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_human(&result);
    }
    Ok(exit_code(&result))
}

pub fn exit_code(result: &HttpsResult) -> u8 {
    if result.error.is_some() {
        return 1;
    }
    match result.status {
        Some(status) if status >= 500 => 1,
        Some(_) => 0,
        None => 1,
    }
}

fn normalize_url(target: &str) -> String {
    if target.contains("://") {
        target.to_string()
    } else {
        format!("https://{target}")
    }
}

pub async fn probe(target: &str, timeout_ms: u64) -> Result<HttpsResult> {
    let url_str = normalize_url(target);
    let url = reqwest::Url::parse(&url_str).with_context(|| format!("URL 无法解析：{url_str}"))?;
    if url.scheme() != "https" {
        return Err(anyhow!(
            "https 命令只支持 https:// URL（收到 {}）",
            url.scheme()
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL 中没有主机名：{url_str}"))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let timeout = Duration::from_millis(timeout_ms.max(1));

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(8))
        .build()
        .context("初始化 HTTP 客户端失败")?;

    let started = Instant::now();
    let response = client.get(url.clone()).send().await;
    let total_ms = round2(started.elapsed().as_secs_f64() * 1000.0);

    let mut result = HttpsResult {
        url: url_str,
        final_url: None,
        status: None,
        http_version: None,
        total_ms,
        tls_verified: None,
        tls_error: None,
        handshake_ms: None,
        cert: None,
        error: None,
    };

    match response {
        Ok(resp) => {
            result.status = Some(resp.status().as_u16());
            result.final_url = Some(resp.url().to_string());
            result.http_version = Some(format!("{:?}", resp.version()));
        }
        Err(err) => {
            result.error = Some(explain_reqwest_error(&err));
        }
    }

    // 独立做一次 TLS 握手，拿证书详情。即使证书校验失败（如过期），也尽量用
    // 不校验证书的握手把证书取出来，方便给出“还剩几天”这类可操作信息。
    match tls_probe(&host, port, timeout_ms).await {
        Ok(tls) => {
            result.tls_verified = Some(tls.verified);
            result.tls_error = tls.verify_error;
            result.handshake_ms = Some(round2(tls.handshake_ms));
            result.cert = tls.cert;
        }
        Err(err) => {
            result.tls_verified = Some(false);
            result.tls_error = Some(format!("{err:#}"));
        }
    }

    Ok(result)
}

fn explain_reqwest_error(err: &reqwest::Error) -> String {
    let mut text = err.to_string();
    if err.is_timeout() {
        text.push_str("（请求超时）");
    } else if err.is_connect() {
        text.push_str("（连接失败）");
    }
    if let Some(source) = std::error::Error::source(err) {
        text.push_str("；原因：");
        text.push_str(&source.to_string());
    }
    text
}

fn verification_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    // 先用 Windows 系统根证书（含企业内网 CA），再用 Mozilla 根补充。
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

async fn tls_probe(host: &str, port: u16, timeout_ms: u64) -> Result<TlsProbe> {
    let server_name = ServerName::try_from(host.to_string())
        .with_context(|| format!("TLS 服务器名无效：{host}"))?;

    let mut verifying = ClientConfig::builder()
        .with_root_certificates(verification_roots())
        .with_no_client_auth();
    verifying.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(verifying));

    let connect = async {
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .with_context(|| format!("连接 {host}:{port} 失败"))?;
        let started = Instant::now();
        let tls = connector
            .connect(server_name.clone(), stream)
            .await
            .map_err(|e| anyhow!("TLS 握手失败：{e}"))?;
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        let certs: Vec<CertificateDer<'static>> = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(|certs| certs.to_vec())
            .unwrap_or_default();
        Ok::<_, anyhow::Error>((elapsed, certs))
    };

    match tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), connect).await {
        Ok(Ok((elapsed, certs))) => {
            let cert = certs.first().and_then(|der| parse_cert(der.as_ref()).ok());
            Ok(TlsProbe {
                verified: true,
                verify_error: None,
                handshake_ms: elapsed,
                cert,
            })
        }
        Ok(Err(err)) => {
            let verify_error = format!("{err:#}");
            let tls = timeout_permissive_handshake(host, port, server_name, timeout_ms).await;
            match tls {
                Ok((elapsed, certs)) => Ok(TlsProbe {
                    verified: false,
                    verify_error: Some(verify_error),
                    handshake_ms: elapsed,
                    cert: certs.first().and_then(|der| parse_cert(der.as_ref()).ok()),
                }),
                Err(second) => Err(anyhow!(
                    "标准校验收到的错误：{verify_error}；不校验证书的重试也失败：{second:#}"
                )),
            }
        }
        Err(_) => Err(anyhow!("TLS 握手超时（{timeout_ms} ms）")),
    }
}

async fn timeout_permissive_handshake(
    host: &str,
    port: u16,
    server_name: ServerName<'static>,
    timeout_ms: u64,
) -> Result<(f64, Vec<CertificateDer<'static>>)> {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let connect = async {
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .with_context(|| format!("连接 {host}:{port} 失败"))?;
        let started = Instant::now();
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| anyhow!("不校验证书的 TLS 握手失败：{e}"))?;
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        let certs: Vec<CertificateDer<'static>> = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(|certs| certs.to_vec())
            .unwrap_or_default();
        Ok::<_, anyhow::Error>((elapsed, certs))
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), connect).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(anyhow!("TLS 握手超时（{timeout_ms} ms）")),
    }
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl NoCertificateVerification {
    fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn parse_cert(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("证书解析失败：{e}"))?;
    let validity = cert.validity();
    let not_after_ts = validity.not_after.timestamp();
    let days_remaining = (not_after_ts - Utc::now().timestamp()) / 86_400;

    let mut dns_names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                dns_names.push((*dns).to_string());
            }
        }
    }

    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        valid_from: validity.not_before.to_rfc2822().unwrap_or_default(),
        valid_until: validity.not_after.to_rfc2822().unwrap_or_default(),
        days_remaining,
        dns_names,
        serial: cert.raw_serial_as_string(),
    })
}

fn print_human(result: &HttpsResult) {
    println!("HTTPS 探测：{}", result.url);
    match &result.error {
        Some(err) => {
            println!("请求结果：失败 — {err}");
        }
        None => {
            println!(
                "HTTP 状态：{}",
                result
                    .status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
            if let Some(version) = &result.http_version {
                println!("HTTP 版本：{version}");
            }
            if let Some(final_url) = &result.final_url {
                println!("最终 URL：{final_url}");
            }
            println!("请求耗时：{:.1} ms", result.total_ms);
        }
    }
    if let Some(tls) = result.tls_verified {
        println!(
            "证书校验：{}",
            if tls {
                "通过".to_string()
            } else {
                "未通过".to_string()
            }
        );
    }
    if let Some(handshake) = result.handshake_ms {
        println!("TLS 握手：{:.1} ms", handshake);
    }
    if let Some(cert) = &result.cert {
        println!("证书主体：{}", cert.subject);
        println!("证书颁发者：{}", cert.issuer);
        println!("证书有效期：{} → {}", cert.valid_from, cert.valid_until);
        println!("证书剩余：{} 天", cert.days_remaining);
        if !cert.dns_names.is_empty() {
            let shown = cert
                .dns_names
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            if cert.dns_names.len() > 8 {
                println!(
                    "SAN（前 8 个，共 {} 个）：{}，…",
                    cert.dns_names.len(),
                    shown
                );
            } else {
                println!("SAN：{shown}");
            }
        }
    }
    if let Some(err) = &result.tls_error {
        println!("TLS 校验详情：{err}");
    }
    if let Some(cert) = &result.cert {
        if cert.days_remaining < 0 {
            println!("提醒：证书已过期（{} 天）。", -cert.days_remaining);
        } else if cert.days_remaining < 30 {
            println!("提醒：证书将在 {} 天内过期。", cert.days_remaining + 1);
        }
    }
    if let Some(status) = result.status {
        if status >= 500 {
            println!("提醒：服务端返回 5xx，说明网络可达但服务异常。");
        } else if status >= 400 {
            println!("提醒：返回 4xx。网络与 TLS 可达，请求被服务端拒绝（检查路径/鉴权）。");
        }
    }
    if result.error.is_some() {
        println!("提示：本工具默认不走系统代理（避免把代理问题误判成链路问题）。");
    }
}
