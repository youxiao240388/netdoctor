//! netdoctor 的桌面可视化操作台（egui / eframe）。
//!
//! 设计原则：不阻塞 UI；探测在后台线程 + 自己的 tokio current_thread runtime 里跑，
//! 通过 channel 把结果送回。CLI 的探针函数与这里完全共用。

use crate::cli::{DnsType, DoctorArgs};
use crate::dns::{self, DnsResult};
use crate::doctor::{self, DoctorReport};
use crate::https::{self, HttpsResult};
use crate::local::{self, IfaceSnapshot};
use crate::model::Status;
use crate::ping::{self, PingResult};
use crate::tcp::{self, TcpResult};
use crate::util::{self, Family};
use chrono::{DateTime, Local};
use eframe::egui;
use egui::{
    Align, Align2, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Stroke,
    TextStyle, Vec2,
};
use serde::Serialize;
use std::future::Future;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

// ---------- 配色 ----------
// 浅色主题：白底黑字，接近传统 Windows 工具。
const BG: Color32 = Color32::from_rgb(245, 247, 250);
const SIDEBAR: Color32 = Color32::from_rgb(255, 255, 255);
const CARD: Color32 = Color32::from_rgb(255, 255, 255);
const INSET: Color32 = Color32::from_rgb(243, 246, 250);
const BORDER: Color32 = Color32::from_rgb(210, 218, 228);
const TEXT: Color32 = Color32::from_rgb(24, 32, 44);
const MUTED: Color32 = Color32::from_rgb(92, 106, 124);
const ACCENT: Color32 = Color32::from_rgb(0, 103, 192);
const ACCENT_SOFT: Color32 = Color32::from_rgb(0, 84, 158);
const PASS: Color32 = Color32::from_rgb(22, 118, 66);
const WARN: Color32 = Color32::from_rgb(162, 92, 0);
const FAIL: Color32 = Color32::from_rgb(190, 38, 38);
const SKIP: Color32 = Color32::from_rgb(107, 114, 128);

fn status_color(status: Status) -> Color32 {
    match status {
        Status::Pass => PASS,
        Status::Warn => WARN,
        Status::Fail => FAIL,
        Status::Skip => SKIP,
    }
}

// ---------- 异步任务包装 ----------
struct Job<T> {
    rx: Option<Receiver<Result<T, String>>>,
    outcome: Option<Result<T, String>>,
}

impl<T> Job<T> {
    fn new() -> Self {
        Self {
            rx: None,
            outcome: None,
        }
    }

    fn is_running(&self) -> bool {
        self.rx.is_some()
    }

    fn poll(&mut self) {
        if self.rx.is_none() {
            return;
        }
        let received = match self.rx.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(v)) => Some(v),
            Some(Err(TryRecvError::Empty)) => None,
            Some(Err(TryRecvError::Disconnected)) => {
                Some(Err("后台任务异常结束（没有返回结果）".to_string()))
            }
            None => None,
        };
        if let Some(value) = received {
            self.rx = None;
            self.outcome = Some(value);
        }
    }
}

fn spawn_job<T: Send + 'static>(
    ctx: &egui::Context,
    job: &mut Job<T>,
    fut: impl Future<Output = Result<T, String>> + Send + 'static,
) {
    let (tx, rx) = mpsc::channel();
    job.rx = Some(rx);
    job.outcome = None;
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let out = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt.block_on(fut),
            Err(err) => Err(format!("无法启动异步运行时：{err}")),
        };
        let _ = tx.send(out);
        ctx.request_repaint();
    });
}

// ---------- 表单模型 ----------
#[derive(Clone, Copy, PartialEq, Eq)]
enum FamilyChoice {
    Auto,
    V4,
    V6,
}

impl FamilyChoice {
    fn label(self) -> &'static str {
        match self {
            FamilyChoice::Auto => "自动（系统顺序）",
            FamilyChoice::V4 => "仅 IPv4",
            FamilyChoice::V6 => "仅 IPv6",
        }
    }

    fn family(self) -> Family {
        match self {
            FamilyChoice::Auto => Family::Any,
            FamilyChoice::V4 => Family::V4,
            FamilyChoice::V6 => Family::V6,
        }
    }
}

fn family_combo(ui: &mut egui::Ui, id: &str, family: &mut FamilyChoice) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(family.label())
        .width(150.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(family, FamilyChoice::Auto, FamilyChoice::Auto.label());
            ui.selectable_value(family, FamilyChoice::V4, FamilyChoice::V4.label());
            ui.selectable_value(family, FamilyChoice::V6, FamilyChoice::V6.label());
        });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Doctor,
    Ping,
    Tcp,
    Dns,
    Https,
    Iface,
    Reports,
    About,
}

const TABS: &[(Tab, &str, &str)] = &[
    (
        Tab::Doctor,
        "一键体检",
        "从本机网络到 HTTPS 逐层检查，先给结论，再给证据。",
    ),
    (
        Tab::Ping,
        "Ping 探测",
        "ICMP 连续探测：时延、丢包、抖动和逐次样本。",
    ),
    (
        Tab::Tcp,
        "端口探测",
        "TCP 握手连通性与时延统计。只测试你显式指定的单个端口。",
    ),
    (
        Tab::Dns,
        "DNS 查询",
        "查询常见记录类型，可指定 DNS 服务器。",
    ),
    (
        Tab::Https,
        "HTTPS 证书",
        "状态码、耗时、TLS 证书有效期与 SAN。",
    ),
    (
        Tab::Iface,
        "本机网络",
        "活动网卡、地址、网关、DNS 服务器与 MAC。",
    ),
    (Tab::Reports, "报告记录", "已经导出的 Markdown 体检报告。"),
    (Tab::About, "关于", "版本、边界与开源说明。"),
];

struct PingUi {
    host: String,
    count: u32,
    timeout_ms: u64,
    interval_ms: u64,
    family: FamilyChoice,
    job: Job<PingResult>,
    form_error: Option<String>,
}

struct TcpUi {
    host: String,
    port: u16,
    count: u32,
    timeout_ms: u64,
    interval_ms: u64,
    family: FamilyChoice,
    job: Job<TcpResult>,
    form_error: Option<String>,
}

struct DnsUi {
    name: String,
    rtype: DnsType,
    server: String,
    timeout_ms: u64,
    job: Job<DnsResult>,
    form_error: Option<String>,
}

struct HttpsUi {
    target: String,
    timeout_ms: u64,
    job: Job<HttpsResult>,
    form_error: Option<String>,
}

struct DoctorUi {
    target: String,
    port: u16,
    count: u32,
    timeout_ms: u64,
    job: Job<DoctorReport>,
    form_error: Option<String>,
    saved_note: Option<String>,
    action_error: Option<String>,
}

struct IfaceUi {
    outcome: Option<Result<IfaceSnapshot, String>>,
}

impl IfaceUi {
    fn new() -> Self {
        Self {
            outcome: Some(local::snapshot().map_err(|e| format!("{e:#}"))),
        }
    }

    fn refresh(&mut self) {
        self.outcome = Some(local::snapshot().map_err(|e| format!("{e:#}")));
    }
}

struct ReportEntry {
    path: PathBuf,
    name: String,
    size: u64,
    modified: DateTime<Local>,
}

struct ReportsUi {
    files: Vec<ReportEntry>,
    selected: Option<(PathBuf, String)>,
    error: Option<String>,
    loaded: bool,
}

impl ReportsUi {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            selected: None,
            error: None,
            loaded: false,
        }
    }

    fn refresh(&mut self) {
        self.loaded = true;
        self.error = None;
        let dir = report_dir();
        let mut files: Vec<ReportEntry> = Vec::new();
        match std::fs::read_dir(&dir) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("md") {
                        continue;
                    }
                    let Ok(md) = entry.metadata() else { continue };
                    if !md.is_file() {
                        continue;
                    }
                    let modified = md
                        .modified()
                        .map(DateTime::<Local>::from)
                        .unwrap_or_else(|_| Local::now());
                    files.push(ReportEntry {
                        name: entry.file_name().to_string_lossy().to_string(),
                        path,
                        size: md.len(),
                        modified,
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                self.error = Some(format!("读取报告目录失败：{err}"));
            }
        }
        files.sort_by_key(|f| std::cmp::Reverse(f.modified));
        self.files = files;
        let selected_still_exists = self
            .selected
            .as_ref()
            .map(|(path, _)| self.files.iter().any(|f| &f.path == path))
            .unwrap_or(true);
        if !selected_still_exists {
            self.selected = None;
        }
    }
}

pub struct App {
    tab: Tab,
    doctor: DoctorUi,
    ping: PingUi,
    tcp: TcpUi,
    dns: DnsUi,
    https: HttpsUi,
    iface: IfaceUi,
    reports: ReportsUi,
    /// 仅用于开发/文档：设 NETDOCTOR_SCREENSHOT=<png 路径> 时渲染一帧后写图退出。
    screenshot: Option<ScreenshotState>,
}

struct ScreenshotState {
    path: PathBuf,
    started: Instant,
    requested: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let mut app = Self {
            tab: Tab::Doctor,
            doctor: DoctorUi {
                target: String::new(),
                port: 443,
                count: 3,
                timeout_ms: 2000,
                job: Job::new(),
                form_error: None,
                saved_note: None,
                action_error: None,
            },
            ping: PingUi {
                host: String::new(),
                count: 4,
                timeout_ms: 1000,
                interval_ms: 300,
                family: FamilyChoice::Auto,
                job: Job::new(),
                form_error: None,
            },
            tcp: TcpUi {
                host: String::new(),
                port: 443,
                count: 4,
                timeout_ms: 2000,
                interval_ms: 300,
                family: FamilyChoice::Auto,
                job: Job::new(),
                form_error: None,
            },
            dns: DnsUi {
                name: String::new(),
                rtype: DnsType::A,
                server: String::new(),
                timeout_ms: 5000,
                job: Job::new(),
                form_error: None,
            },
            https: HttpsUi {
                target: String::new(),
                timeout_ms: 10000,
                job: Job::new(),
                form_error: None,
            },
            iface: IfaceUi::new(),
            reports: ReportsUi::new(),
            screenshot: None,
        };

        if let Ok(path) = std::env::var("NETDOCTOR_SCREENSHOT") {
            app.screenshot = Some(ScreenshotState {
                path: PathBuf::from(path),
                started: Instant::now(),
                requested: false,
            });
            if let Ok(tab) = std::env::var("NETDOCTOR_SCREENSHOT_TAB") {
                app.tab = match tab.as_str() {
                    "ping" => Tab::Ping,
                    "tcp" => Tab::Tcp,
                    "dns" => Tab::Dns,
                    "https" => Tab::Https,
                    "iface" => Tab::Iface,
                    "reports" => Tab::Reports,
                    "about" => Tab::About,
                    _ => Tab::Doctor,
                };
            }
            if let Ok(target) = std::env::var("NETDOCTOR_SCREENSHOT_TARGET") {
                start_screenshot_job(&mut app, &cc.egui_ctx, target);
            }
        }
        app
    }

    fn current_job_running(&self) -> bool {
        match self.tab {
            Tab::Doctor => self.doctor.job.is_running(),
            Tab::Ping => self.ping.job.is_running(),
            Tab::Tcp => self.tcp.job.is_running(),
            Tab::Dns => self.dns.job.is_running(),
            Tab::Https => self.https.job.is_running(),
            Tab::Iface | Tab::Reports | Tab::About => false,
        }
    }

    fn poll_jobs(&mut self) {
        self.doctor.job.poll();
        self.ping.job.poll();
        self.tcp.job.poll();
        self.dns.job.poll();
        self.https.job.poll();
    }

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(
            RichText::new("netdoctor")
                .size(24.0)
                .strong()
                .color(ACCENT_SOFT),
        );
        ui.label(
            RichText::new("网络医生 · 可视化排障操作台")
                .size(11.5)
                .color(MUTED),
        );
        ui.add_space(26.0);

        for (tab, label, _) in TABS {
            let selected = self.tab == *tab;
            let text_color = if selected { Color32::WHITE } else { TEXT };
            let fill = if selected {
                ACCENT
            } else {
                Color32::TRANSPARENT
            };
            let button = egui::Button::new(
                RichText::new(format!("  {label}"))
                    .size(14.5)
                    .strong()
                    .color(text_color),
            )
            .fill(fill)
            .stroke(Stroke::new(1.0, Color32::TRANSPARENT))
            .corner_radius(CornerRadius::same(8));
            if ui.add_sized([ui.available_width(), 36.0], button).clicked() {
                self.tab = *tab;
                if *tab == Tab::Reports {
                    self.reports.refresh();
                }
            }
            ui.add_space(3.0);
        }

        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            ui.label(
                RichText::new(format!(
                    "v{} · 只读诊断 · 免管理员",
                    env!("CARGO_PKG_VERSION")
                ))
                .size(10.5)
                .color(MUTED),
            );
            ui.label(
                RichText::new("直连探测，不走系统代理")
                    .size(10.5)
                    .color(MUTED),
            );
            ui.add_space(4.0);
        });
    }

    fn footer(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("提示：doctor 默认针对 HTTPS 站点（443）；测数据库等非 HTTPS 端口请用「端口探测」。")
                    .size(11.0)
                    .color(MUTED),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let dir_text = if self.screenshot.is_some() {
                    "C:\\Users\\<你>\\Documents\\netdoctor\\reports".to_string()
                } else {
                    short_path(&report_dir())
                };
                ui.label(
                    RichText::new(format!("报告目录：{dir_text}"))
                        .size(10.5)
                        .color(MUTED),
                );
            });
        });
    }

    fn main_view(&mut self, ui: &mut egui::Ui) {
        let (_, title, subtitle) = TABS
            .iter()
            .find(|(t, _, _)| *t == self.tab)
            .expect("tab exists");
        ui.label(RichText::new(*title).size(25.0).strong().color(TEXT));
        ui.label(RichText::new(*subtitle).size(13.0).color(MUTED));
        ui.add_space(16.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| match self.tab {
                Tab::Doctor => self.doctor_view(ui),
                Tab::Ping => self.ping_view(ui),
                Tab::Tcp => self.tcp_view(ui),
                Tab::Dns => self.dns_view(ui),
                Tab::Https => self.https_view(ui),
                Tab::Iface => self.iface_view(ui),
                Tab::Reports => self.reports_view(ui),
                Tab::About => self.about_view(ui),
            });
    }

    // ====================== 一键体检 ======================
    fn doctor_view(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let d = &mut self.doctor;

        card(ui, |ui| {
            ui.label(RichText::new("体检参数").strong().color(TEXT));
            ui.add_space(6.0);
            egui::Grid::new("doctor-form")
                .num_columns(4)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(field_label("目标"));
                    ui.add_sized(
                        [280.0, 26.0],
                        egui::TextEdit::singleline(&mut d.target)
                            .hint_text("example.com 或 192.168.1.1"),
                    );
                    ui.label(field_label("端口"));
                    ui.add(egui::DragValue::new(&mut d.port).range(1..=65535));
                    ui.end_row();

                    ui.label(field_label("Ping 次数"));
                    ui.add(egui::DragValue::new(&mut d.count).range(1..=20));
                    ui.label(field_label("单次超时"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut d.timeout_ms).range(200..=30000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(
                RichText::new("doctor 会依次检查本机网卡 → DNS → ICMP → TCP → HTTPS。目标端口应为 HTTPS 端口。")
                    .size(12.0)
                    .color(MUTED),
            );

            if let Some(err) = &d.form_error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).color(WARN).size(12.5));
            }

            ui.add_space(8.0);
            let running = d.job.is_running();
            let mut start = false;
            ui.horizontal(|ui| {
                start = ui
                    .add_enabled(!running, primary_button("开始体检"))
                    .clicked();
                if running {
                    ui.add_space(8.0);
                    ui.spinner();
                    ui.label(RichText::new("正在逐层体检，请稍候…").color(MUTED));
                }
            });

            if start {
                let target = d.target.trim().to_string();
                if target.is_empty() {
                    d.form_error = Some("请先填写目标主机名或 IP".to_string());
                } else if d.port == 0 {
                    d.form_error = Some("端口必须在 1–65535 之间".to_string());
                } else {
                    d.form_error = None;
                    d.saved_note = None;
                    d.action_error = None;
                    let args = DoctorArgs {
                        target,
                        port: d.port,
                        count: d.count.max(1),
                        timeout_ms: d.timeout_ms.max(1),
                        report: None,
                        json: false,
                    };
                    let fut =
                        async move { doctor::diagnose(&args).await.map_err(|e| format!("{e:#}")) };
                    spawn_job(&ctx, &mut d.job, fut);
                }
            }
        });

        ui.add_space(14.0);

        if let Some(outcome) = &d.job.outcome {
            match outcome {
                Err(err) => {
                    error_box(ui, &format!("体检执行失败：{err}"));
                }
                Ok(report) => {
                    doctor_report_view(ui, report);
                }
            }
        }

        if matches!(&d.job.outcome, Some(Ok(_))) {
            ui.add_space(4.0);
            let mut export_clicked = false;
            let mut open_clicked = false;
            ui.horizontal(|ui| {
                export_clicked = secondary_button(ui, "导出 Markdown 报告").clicked();
                open_clicked = secondary_button(ui, "打开报告目录").clicked();
            });
            if export_clicked {
                d.save_report();
            }
            if open_clicked {
                match open_report_dir() {
                    Ok(()) => {}
                    Err(err) => d.action_error = Some(err),
                }
            }
            if let Some(note) = &d.saved_note {
                ui.add_space(2.0);
                ui.label(RichText::new(note).size(12.0).color(PASS));
            }
            if let Some(err) = &d.action_error {
                ui.label(RichText::new(err).size(12.0).color(FAIL));
            }
        }
    }

    // ====================== Ping ======================
    fn ping_view(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let p = &mut self.ping;

        card(ui, |ui| {
            ui.label(RichText::new("Ping 参数").strong().color(TEXT));
            ui.add_space(6.0);
            egui::Grid::new("ping-form")
                .num_columns(4)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(field_label("主机"));
                    ui.add_sized(
                        [280.0, 26.0],
                        egui::TextEdit::singleline(&mut p.host)
                            .hint_text("192.168.1.1 或 example.com"),
                    );
                    ui.label(field_label("地址族"));
                    family_combo(ui, "ping-family", &mut p.family);
                    ui.end_row();

                    ui.label(field_label("次数"));
                    ui.add(egui::DragValue::new(&mut p.count).range(1..=50));
                    ui.label(field_label("单次超时"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut p.timeout_ms).range(100..=10000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.end_row();

                    ui.label(field_label("间隔"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut p.interval_ms).range(0..=10000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.label("");
                    ui.label("");
                    ui.end_row();
                });

            if let Some(err) = &p.form_error {
                ui.label(RichText::new(err).color(WARN).size(12.5));
            }

            ui.add_space(8.0);
            let running = p.job.is_running();
            let mut start = false;
            ui.horizontal(|ui| {
                start = ui
                    .add_enabled(!running, primary_button("开始 Ping"))
                    .clicked();
                if running {
                    ui.add_space(8.0);
                    ui.spinner();
                    ui.label(RichText::new("正在探测…").color(MUTED));
                }
            });

            if start {
                let host = p.host.trim().to_string();
                if host.is_empty() {
                    p.form_error = Some("请先填写主机名或 IP".to_string());
                } else {
                    p.form_error = None;
                    let count = p.count.max(1);
                    let timeout_ms = p.timeout_ms.max(1);
                    let interval_ms = p.interval_ms;
                    let family = p.family.family();
                    let fut = async move {
                        let addrs = util::resolve_host(&host, 0, &family)
                            .await
                            .map_err(|e| format!("{e:#}"))?;
                        let ip = addrs[0].ip();
                        ping::probe(&host, ip, count, timeout_ms, interval_ms)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    };
                    spawn_job(&ctx, &mut p.job, fut);
                }
            }
        });

        ui.add_space(14.0);
        if let Some(outcome) = &p.job.outcome {
            match outcome {
                Err(err) => error_box(ui, &format!("Ping 失败：{err}")),
                Ok(res) => ping_result_view(ui, res),
            }
        }
    }

    // ====================== TCP ======================
    fn tcp_view(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let t = &mut self.tcp;

        card(ui, |ui| {
            ui.label(RichText::new("端口探测参数").strong().color(TEXT));
            ui.add_space(6.0);
            egui::Grid::new("tcp-form")
                .num_columns(4)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(field_label("主机"));
                    ui.add_sized(
                        [280.0, 26.0],
                        egui::TextEdit::singleline(&mut t.host)
                            .hint_text("10.0.0.10 或 example.com"),
                    );
                    ui.label(field_label("端口"));
                    ui.add(egui::DragValue::new(&mut t.port).range(1..=65535));
                    ui.end_row();

                    ui.label(field_label("次数"));
                    ui.add(egui::DragValue::new(&mut t.count).range(1..=50));
                    ui.label(field_label("单次超时"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut t.timeout_ms).range(100..=30000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.end_row();

                    ui.label(field_label("间隔"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut t.interval_ms).range(0..=10000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.label(field_label("地址族"));
                    family_combo(ui, "tcp-family", &mut t.family);
                    ui.end_row();
                });

            if let Some(err) = &t.form_error {
                ui.label(RichText::new(err).color(WARN).size(12.5));
            }

            ui.add_space(8.0);
            let running = t.job.is_running();
            let mut start = false;
            ui.horizontal(|ui| {
                start = ui
                    .add_enabled(!running, primary_button("开始探测"))
                    .clicked();
                if running {
                    ui.add_space(8.0);
                    ui.spinner();
                    ui.label(RichText::new("正在连接…").color(MUTED));
                }
            });

            if start {
                let host = t.host.trim().to_string();
                if host.is_empty() {
                    t.form_error = Some("请先填写主机名或 IP".to_string());
                } else if t.port == 0 {
                    t.form_error = Some("端口必须在 1–65535 之间".to_string());
                } else {
                    t.form_error = None;
                    let port = t.port;
                    let count = t.count.max(1);
                    let timeout_ms = t.timeout_ms.max(1);
                    let interval_ms = t.interval_ms;
                    let family = t.family.family();
                    let fut = async move {
                        tcp::probe(&host, port, count, timeout_ms, interval_ms, &family)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    };
                    spawn_job(&ctx, &mut t.job, fut);
                }
            }
        });

        ui.add_space(14.0);
        if let Some(outcome) = &t.job.outcome {
            match outcome {
                Err(err) => error_box(ui, &format!("TCP 探测失败：{err}")),
                Ok(res) => tcp_result_view(ui, res),
            }
        }
    }

    // ====================== DNS ======================
    fn dns_view(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let d = &mut self.dns;

        card(ui, |ui| {
            ui.label(RichText::new("DNS 查询参数").strong().color(TEXT));
            ui.add_space(6.0);
            egui::Grid::new("dns-form")
                .num_columns(4)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(field_label("域名 / IP"));
                    ui.add_sized(
                        [280.0, 26.0],
                        egui::TextEdit::singleline(&mut d.name)
                            .hint_text("example.com（PTR 可填 8.8.8.8）"),
                    );
                    ui.label(field_label("记录类型"));
                    egui::ComboBox::from_id_salt("dns-type")
                        .selected_text(d.rtype.label())
                        .width(100.0)
                        .show_ui(ui, |ui| {
                            for t in [
                                DnsType::A,
                                DnsType::Aaaa,
                                DnsType::Cname,
                                DnsType::Mx,
                                DnsType::Txt,
                                DnsType::Ns,
                                DnsType::Soa,
                                DnsType::Ptr,
                            ] {
                                ui.selectable_value(&mut d.rtype, t, t.label());
                            }
                        });
                    ui.end_row();

                    ui.label(field_label("DNS 服务器"));
                    ui.add_sized(
                        [280.0, 26.0],
                        egui::TextEdit::singleline(&mut d.server)
                            .hint_text("留空 = 系统 DNS；例如 223.5.5.5"),
                    );
                    ui.label(field_label("超时"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut d.timeout_ms).range(200..=30000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.end_row();
                });

            if let Some(err) = &d.form_error {
                ui.label(RichText::new(err).color(WARN).size(12.5));
            }

            ui.add_space(8.0);
            let running = d.job.is_running();
            let mut start = false;
            ui.horizontal(|ui| {
                start = ui
                    .add_enabled(!running, primary_button("查询 DNS"))
                    .clicked();
                if running {
                    ui.add_space(8.0);
                    ui.spinner();
                    ui.label(RichText::new("正在查询…").color(MUTED));
                }
            });

            if start {
                let name = d.name.trim().to_string();
                if name.is_empty() {
                    d.form_error = Some("请先填写要查询的域名或 IP".to_string());
                } else {
                    d.form_error = None;
                    let rtype = d.rtype;
                    let timeout_ms = d.timeout_ms.max(1);
                    let server = d.server.trim().to_string();
                    if !server.is_empty() && server.parse::<std::net::IpAddr>().is_err() {
                        d.form_error =
                            Some("DNS 服务器必须是 IP 地址（例如 223.5.5.5）".to_string());
                    } else {
                        let server = if server.is_empty() {
                            None
                        } else {
                            Some(server)
                        };
                        let fut = async move {
                            dns::lookup(&name, rtype, server.as_deref(), timeout_ms)
                                .await
                                .map_err(|e| format!("{e:#}"))
                        };
                        spawn_job(&ctx, &mut d.job, fut);
                    }
                }
            }
        });

        ui.add_space(14.0);
        if let Some(outcome) = &d.job.outcome {
            match outcome {
                Err(err) => error_box(ui, &format!("DNS 查询失败：{err}")),
                Ok(res) => dns_result_view(ui, res),
            }
        }
    }

    // ====================== HTTPS ======================
    fn https_view(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let h = &mut self.https;

        card(ui, |ui| {
            ui.label(RichText::new("HTTPS 探测参数").strong().color(TEXT));
            ui.add_space(6.0);
            egui::Grid::new("https-form")
                .num_columns(4)
                .spacing([12.0, 10.0])
                .show(ui, |ui| {
                    ui.label(field_label("URL / 主机"));
                    ui.add_sized(
                        [340.0, 26.0],
                        egui::TextEdit::singleline(&mut h.target)
                            .hint_text("https://example.com 或 example.com"),
                    );
                    ui.label(field_label("超时"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut h.timeout_ms).range(500..=60000));
                        ui.label(RichText::new("ms").color(MUTED).size(12.0));
                    });
                    ui.end_row();
                });

            if let Some(err) = &h.form_error {
                ui.label(RichText::new(err).color(WARN).size(12.5));
            }

            ui.add_space(8.0);
            let running = h.job.is_running();
            let mut start = false;
            ui.horizontal(|ui| {
                start = ui
                    .add_enabled(!running, primary_button("开始探测"))
                    .clicked();
                if running {
                    ui.add_space(8.0);
                    ui.spinner();
                    ui.label(RichText::new("正在握手并读取证书…").color(MUTED));
                }
            });

            if start {
                let target = h.target.trim().to_string();
                if target.is_empty() {
                    h.form_error = Some("请先填写 URL 或主机名".to_string());
                } else if target.contains("://") && !target.starts_with("https://") {
                    h.form_error = Some("只支持 https:// URL".to_string());
                } else {
                    h.form_error = None;
                    let timeout_ms = h.timeout_ms.max(1);
                    let fut = async move {
                        https::probe(&target, timeout_ms)
                            .await
                            .map_err(|e| format!("{e:#}"))
                    };
                    spawn_job(&ctx, &mut h.job, fut);
                }
            }
        });

        ui.add_space(14.0);
        if let Some(outcome) = &h.job.outcome {
            match outcome {
                Err(err) => error_box(ui, &format!("HTTPS 探测失败：{err}")),
                Ok(res) => https_result_view(ui, res),
            }
        }
    }

    // ====================== 本机网络 ======================
    fn iface_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if secondary_button(ui, "刷新本机网络").clicked() {
                self.iface.refresh();
            }
            ui.label(
                RichText::new(
                    "仅列出 Up 且非回环的网卡；数据来自 Windows 系统 API（ipconfig crate）",
                )
                .size(12.0)
                .color(MUTED),
            );
        });
        ui.add_space(10.0);

        match &self.iface.outcome {
            None => {
                ui.spinner();
            }
            Some(Err(err)) => error_box(ui, &format!("读取本机网络信息失败：{err}")),
            Some(Ok(snap)) => {
                if snap.adapters.is_empty() {
                    ui.label(RichText::new("没有发现活动的非回环网卡。").color(WARN));
                }
                for a in &snap.adapters {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&a.name).size(17.0).strong().color(TEXT));
                            pill(ui, &a.kind, ACCENT);
                            ui.label(
                                RichText::new(format!("IPv4 metric {}", a.ipv4_metric))
                                    .size(11.5)
                                    .color(MUTED),
                            );
                        });
                        if !a.description.is_empty() {
                            ui.label(RichText::new(&a.description).size(11.5).color(MUTED));
                        }
                        ui.add_space(4.0);
                        if !a.ipv4.is_empty() {
                            kv_row(ui, "IPv4", &a.ipv4.join(", "));
                        }
                        if !a.ipv6.is_empty() {
                            kv_row(ui, "IPv6", &a.ipv6.join(", "));
                        }
                        if !a.prefixes.is_empty() {
                            kv_row(ui, "子网", &a.prefixes.join(", "));
                        }
                        kv_row(ui, "网关", &join_or_dash(&a.gateways));
                        kv_row(ui, "DNS", &join_or_dash(&a.dns_servers));
                        kv_row(ui, "MAC", a.mac.as_deref().unwrap_or("-"));
                    });
                    ui.add_space(10.0);
                }
                json_block(ui, "iface-json", snap);
            }
        }
    }

    // ====================== 报告记录 ======================
    fn reports_view(&mut self, ui: &mut egui::Ui) {
        if !self.reports.loaded {
            self.reports.refresh();
        }
        ui.horizontal(|ui| {
            if secondary_button(ui, "刷新列表").clicked() {
                self.reports.refresh();
            }
            if secondary_button(ui, "打开报告目录").clicked() {
                let _ = open_report_dir();
            }
        });
        ui.label(
            RichText::new(format!("报告目录：{}", report_dir().display()))
                .size(11.5)
                .color(MUTED),
        );
        if let Some(err) = &self.reports.error {
            ui.label(RichText::new(err).color(FAIL).size(12.0));
        }
        ui.add_space(6.0);

        if self.reports.files.is_empty() {
            card(ui, |ui| {
                ui.label(
                    RichText::new("还没有导出报告。")
                        .size(16.0)
                        .strong()
                        .color(TEXT),
                );
                ui.label(
                    RichText::new("去「一键体检」跑一次体检，然后点击「导出 Markdown 报告」。")
                        .size(12.5)
                        .color(MUTED),
                );
            });
            return;
        }

        card(ui, |ui| {
            egui::ScrollArea::vertical()
                .max_height(190.0)
                .show(ui, |ui| {
                    for f in &self.reports.files {
                        let selected = self
                            .reports
                            .selected
                            .as_ref()
                            .map(|(p, _)| p == &f.path)
                            .unwrap_or(false);
                        let label = format!(
                            "{}   ·   {:.1} KB   ·   {}",
                            f.name,
                            f.size as f64 / 1024.0,
                            f.modified.format("%Y-%m-%d %H:%M")
                        );
                        let text_color = if selected { ACCENT_SOFT } else { TEXT };
                        if ui
                            .add(
                                egui::Button::new(RichText::new(label).color(text_color))
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::NONE),
                            )
                            .clicked()
                        {
                            match std::fs::read_to_string(&f.path) {
                                Ok(content) => {
                                    self.reports.selected = Some((f.path.clone(), content));
                                }
                                Err(err) => {
                                    self.reports.error = Some(format!("读取报告失败：{err}"));
                                }
                            }
                        }
                    }
                });
        });

        ui.add_space(10.0);
        if let Some((path, content)) = &self.reports.selected {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("预览：{}", path.display()))
                        .size(12.0)
                        .color(MUTED),
                );
                if ui.small_button("打开所在文件夹").clicked() {
                    let _ = open_in_explorer(path);
                }
            });
            Frame::new()
                .fill(INSET)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(360.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(content).monospace().size(11.5).color(TEXT),
                                )
                                .wrap(),
                            );
                        });
                });
        }
    }

    // ====================== 关于 ======================
    fn about_view(&self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(
                RichText::new(format!("netdoctor 网络医生 v{}", env!("CARGO_PKG_VERSION")))
                    .size(22.0)
                    .strong()
                    .color(ACCENT_SOFT),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("面向网络工程师和运维的 Windows 优先排障工具箱。")
                    .size(14.0)
                    .color(TEXT),
            );
            ui.add_space(8.0);
            for line in [
                "只读诊断：不改系统配置、不做端口扫描、不抓包、不上传任何数据。",
                "ICMP 走 Windows IcmpSendEcho API：无需管理员、无需 Npcap。",
                "DNS/TLS/HTTP 全部纯 Rust 实现；TLS 使用 rustls + ring，不依赖 OpenSSL。",
                "HTTPS 探测默认直连（no_proxy），避免把代理问题误判成目标链路问题。",
                "doctor 默认按 HTTPS 443 设计；非 HTTPS 端口请用「端口探测」。",
            ] {
                ui.label(
                    RichText::new(format!("  ·  {line}"))
                        .size(12.5)
                        .color(MUTED),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("仓库：").color(MUTED).size(12.0));
                ui.hyperlink_to(
                    "github.com/youxiao240388/netdoctor",
                    "https://github.com/youxiao240388/netdoctor",
                );
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("问题反馈 / Release：")
                        .color(MUTED)
                        .size(12.0),
                );
                ui.hyperlink_to(
                    "github.com/youxiao240388/netdoctor/releases",
                    "https://github.com/youxiao240388/netdoctor/releases",
                );
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "许可：MIT。CLI 仍然保留：在 PowerShell 里运行 netdoctor --help 查看全部命令。",
                )
                .size(12.0)
                .color(MUTED),
            );
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.label(RichText::new("GUI 使用小贴士").strong().color(TEXT));
            ui.add_space(4.0);
            for line in [
                "左侧切换工具；每个页面的「开始…」按钮会调用与命令行相同的探针。",
                "「查看 JSON 原始数据」可以复制结构化结果，便于接入工单或脚本。",
                "导出的 Markdown 报告会保存到：C:\\Users\\<你>\\Documents\\netdoctor\\reports。",
                "报告包含本机名、内网 IP、MAC、DNS 服务器等信息，发给外部前请确认。",
            ] {
                ui.label(
                    RichText::new(format!("  ·  {line}"))
                        .size(12.5)
                        .color(MUTED),
                );
            }
        });
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_jobs();
        let job_running = self.current_job_running();
        if let Some(shot) = &mut self.screenshot {
            if !shot.requested
                && shot.started.elapsed() >= Duration::from_millis(900)
                && !job_running
            {
                shot.requested = true;
                let path = shot.path.clone();
                ctx.request_screenshot(move |image| {
                    let size = image.size();
                    let mut rgba = Vec::with_capacity(size[0] * size[1] * 4);
                    for px in image.pixels().iter() {
                        let arr = px.to_array();
                        rgba.extend_from_slice(&arr);
                    }
                    let _ = image::save_buffer(
                        &path,
                        &rgba,
                        size[0] as u32,
                        size[1] as u32,
                        image::ExtendedColorType::Rgba8,
                    );
                    std::process::exit(0);
                });
                ctx.request_repaint();
            } else if !shot.requested {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::left("netdoctor-nav")
            .resizable(false)
            .exact_size(206.0)
            .frame(
                Frame::new()
                    .fill(SIDEBAR)
                    .inner_margin(Margin::symmetric(16, 16)),
            )
            .show(ui, |ui| self.sidebar(ui));

        egui::Panel::bottom("netdoctor-footer")
            .frame(
                Frame::new()
                    .fill(SIDEBAR)
                    .inner_margin(Margin::symmetric(18, 8)),
            )
            .show(ui, |ui| self.footer(ui));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(Margin::same(24)))
            .show(ui, |ui| self.main_view(ui));
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [245.0 / 255.0, 247.0 / 255.0, 250.0 / 255.0, 1.0]
    }
}

// ====================== 启动 ======================
pub fn run() -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([980.0, 680.0]),
        ..Default::default()
    };
    eframe::run_native(
        "netdoctor · 网络医生",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
    .map_err(|e| format!("{e}"))
}

/// 双击 exe 时控制台是它自己的（控制台进程列表只有自己），把它藏起来，只留 GUI。
/// 如果是在已有终端里启动（例如 PowerShell），控制台进程数 > 1，就不动。
#[cfg(windows)]
pub fn hide_console_if_owned() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut core::ffi::c_void;
        fn GetConsoleProcessList(process_list: *mut u32, process_count: u32) -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn ShowWindow(hwnd: *mut core::ffi::c_void, cmd_show: i32) -> i32;
    }
    unsafe {
        let hwnd = GetConsoleWindow();
        if hwnd.is_null() {
            return;
        }
        let mut list = [0u32; 8];
        let count = GetConsoleProcessList(list.as_mut_ptr(), list.len() as u32);
        if count <= 1 {
            ShowWindow(hwnd, 0); // SW_HIDE
        }
    }
}

#[cfg(not(windows))]
pub fn hide_console_if_owned() {}

// ====================== 样式与通用小部件 ======================
fn setup_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = Color32::WHITE;
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.faint_bg_color = Color32::from_rgb(243, 246, 250);
    visuals.extreme_bg_color = INSET;
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.25);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(244, 247, 250);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(244, 247, 250);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(226, 236, 249);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.active.bg_fill = Color32::from_rgb(207, 225, 246);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    ctx.set_theme(egui::ThemePreference::Light);
    ctx.set_visuals(visuals);

    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.5));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(14.5));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(11.5));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(24.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(12.5));
    });
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, add)
        .inner
}

fn field_label(text: &str) -> RichText {
    RichText::new(text).size(12.5).color(MUTED)
}

fn primary_button(text: &str) -> egui::Button<'static> {
    egui::Button::new(
        RichText::new(text.to_string())
            .strong()
            .color(Color32::WHITE),
    )
    .fill(ACCENT)
    .corner_radius(CornerRadius::same(8))
    .min_size(Vec2::new(136.0, 36.0))
}

fn secondary_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text.to_string()).color(TEXT))
            .fill(Color32::WHITE)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(120.0, 32.0)),
    )
}

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(color.gamma_multiply(0.16))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(color));
        });
}

fn status_pill(ui: &mut egui::Ui, status: Status) {
    pill(ui, status.label(), status_color(status));
}

fn error_box(ui: &mut egui::Ui, text: &str) {
    Frame::new()
        .fill(FAIL.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, FAIL.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(text).color(FAIL).size(13.5)).wrap());
        });
}

fn kv_row(ui: &mut egui::Ui, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [74.0, 20.0],
            egui::Label::new(RichText::new(key).size(12.0).color(MUTED)),
        );
        ui.add(egui::Label::new(RichText::new(value).size(13.0).color(TEXT)).wrap());
    });
}

fn stat_tiles(ui: &mut egui::Ui, tiles: &[(&str, String, Option<String>, Color32)]) {
    ui.horizontal_wrapped(|ui| {
        for (label, value, sub, color) in tiles {
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(170.0);
                        ui.label(RichText::new(*label).size(11.5).color(MUTED));
                        ui.label(RichText::new(value).size(23.0).strong().color(*color));
                        if let Some(sub) = sub {
                            ui.add(
                                egui::Label::new(RichText::new(sub).size(11.0).color(MUTED)).wrap(),
                            );
                        }
                    });
                });
            ui.add_space(6.0);
        }
    });
}

fn json_block(ui: &mut egui::Ui, id: &str, value: &impl Serialize) {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string());
    egui::CollapsingHeader::new(RichText::new("查看 JSON 原始数据").size(12.5).color(MUTED))
        .id_salt(id)
        .show(ui, |ui| {
            if ui.small_button("复制 JSON").clicked() {
                ui.ctx().copy_text(text.clone());
            }
            egui::ScrollArea::vertical()
                .max_height(240.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&text).monospace().size(11.0).color(MUTED))
                            .wrap(),
                    );
                });
        });
}

fn rtt_chart(ui: &mut egui::Ui, values: &[Option<f64>]) {
    if values.is_empty() {
        return;
    }
    let width = ui.available_width().max(280.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 156.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(10), INSET);
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, BORDER),
        egui::StrokeKind::Inside,
    );

    let numbers: Vec<f64> = values.iter().flatten().cloned().collect();
    let max = numbers.iter().cloned().fold(0.0_f64, f64::max).max(1.0);
    let n = values.len() as f32;
    let pad_x = 14.0_f32;
    let base_y = rect.bottom() - 24.0;
    let chart_h = (rect.height() - 50.0).max(20.0);
    let cell_w = (rect.width() - pad_x * 2.0) / n;

    for (i, value) in values.iter().enumerate() {
        let cx = rect.left() + pad_x + cell_w * (i as f32 + 0.5);
        let bw = (cell_w * 0.55).clamp(4.0, 22.0);
        match value {
            Some(v) => {
                let h = ((*v as f32 / max as f32) * chart_h).max(2.0);
                let bar = egui::Rect::from_min_max(
                    egui::pos2(cx - bw / 2.0, base_y - h),
                    egui::pos2(cx + bw / 2.0, base_y),
                );
                painter.rect_filled(bar, CornerRadius::same(3), ACCENT.gamma_multiply(0.9));
                painter.text(
                    egui::pos2(cx, base_y - h - 4.0),
                    Align2::CENTER_BOTTOM,
                    format!("{v:.1}"),
                    FontId::proportional(10.0),
                    TEXT,
                );
            }
            None => {
                let bar = egui::Rect::from_min_max(
                    egui::pos2(cx - bw / 2.0, base_y - 6.0),
                    egui::pos2(cx + bw / 2.0, base_y),
                );
                painter.rect_filled(bar, CornerRadius::same(3), FAIL.gamma_multiply(0.8));
            }
        }
        painter.text(
            egui::pos2(cx, base_y + 6.0),
            Align2::CENTER_TOP,
            format!("{}", i + 1),
            FontId::proportional(10.0),
            MUTED,
        );
    }

    if !numbers.is_empty() {
        let avg = numbers.iter().sum::<f64>() / numbers.len() as f64;
        let y = base_y - ((avg as f32 / max as f32) * chart_h);
        painter.line_segment(
            [
                egui::pos2(rect.left() + 4.0, y),
                egui::pos2(rect.right() - 4.0, y),
            ],
            Stroke::new(1.0, ACCENT_SOFT.gamma_multiply(0.6)),
        );
    }
}

// ====================== 结果视图 ======================
fn doctor_report_view(ui: &mut egui::Ui, report: &DoctorReport) {
    let c = status_color(report.status);
    Frame::new()
        .fill(c.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, c.gamma_multiply(0.5)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(report.status.label())
                        .size(20.0)
                        .strong()
                        .color(c),
                );
                ui.label(
                    RichText::new(format!("目标 {}:{}", report.target, report.port))
                        .size(13.0)
                        .color(MUTED),
                );
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&report.conclusion)
                        .size(15.5)
                        .color(TEXT)
                        .strong(),
                )
                .wrap(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "{} · 本机 {} · 版本 {}",
                    report.started_at, report.hostname, report.version
                ))
                .size(11.0)
                .color(MUTED),
            );
        });
    ui.add_space(10.0);

    for s in &report.steps {
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0, BORDER))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    status_pill(ui, s.status);
                    ui.label(RichText::new(&s.title).size(15.0).strong().color(TEXT));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{:.1} ms", s.elapsed_ms))
                                .size(11.5)
                                .color(MUTED),
                        );
                    });
                });
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(&s.summary).size(13.0).color(TEXT)).wrap());
                if !s.detail.is_null() {
                    egui::CollapsingHeader::new(RichText::new("查看详情").size(12.0).color(MUTED))
                        .id_salt(format!("doctor-step-{}", s.id))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(220.0)
                                .show(ui, |ui| {
                                    let text = serde_json::to_string_pretty(&s.detail)
                                        .unwrap_or_else(|_| "{}".to_string());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(text).monospace().size(11.0).color(MUTED),
                                        )
                                        .wrap(),
                                    );
                                });
                        });
                }
            });
        ui.add_space(8.0);
    }
    json_block(ui, "doctor-json", report);
}

fn ping_result_view(ui: &mut egui::Ui, r: &PingResult) {
    let ok = r.received > 0;
    stat_tiles(
        ui,
        &[
            (
                "已接收 / 已发送",
                format!("{} / {}", r.received, r.sent),
                Some(r.address.clone()),
                if ok { PASS } else { FAIL },
            ),
            (
                "丢包率",
                format!("{:.1}%", r.loss_percent),
                None,
                if r.loss_percent == 0.0 {
                    PASS
                } else if ok {
                    WARN
                } else {
                    FAIL
                },
            ),
            (
                "平均时延",
                r.stats
                    .as_ref()
                    .map(|s| format!("{:.2} ms", s.avg_ms))
                    .unwrap_or_else(|| "-".to_string()),
                r.stats
                    .as_ref()
                    .map(|s| format!("min {:.2} / max {:.2} ms", s.min_ms, s.max_ms)),
                TEXT,
            ),
            (
                "抖动",
                r.stats
                    .as_ref()
                    .and_then(|s| s.jitter_ms)
                    .map(|j| format!("{j:.2} ms"))
                    .unwrap_or_else(|| "-".to_string()),
                Some("相邻成功样本差值的平均".to_string()),
                TEXT,
            ),
        ],
    );

    if !r.samples.is_empty() {
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.label(RichText::new("逐次 RTT（ms）").size(12.0).color(MUTED));
            ui.add_space(2.0);
            let vals: Vec<Option<f64>> = r.samples.iter().map(|s| s.rtt_ms).collect();
            rtt_chart(ui, &vals);
        });
        ui.add_space(10.0);
    }

    card(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height(260.0)
            .show(ui, |ui| {
                egui::Grid::new("ping-samples")
                    .striped(true)
                    .num_columns(4)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        for h in ["#", "结果", "RTT (ms)", "备注"] {
                            ui.label(RichText::new(h).size(11.5).color(MUTED).strong());
                        }
                        ui.end_row();
                        for s in &r.samples {
                            ui.label(RichText::new(s.seq.to_string()).color(TEXT));
                            ui.label(
                                RichText::new(if s.success { "回复" } else { "失败" })
                                    .color(if s.success { PASS } else { FAIL }),
                            );
                            ui.label(
                                RichText::new(
                                    s.rtt_ms
                                        .map(|v| format!("{v:.2}"))
                                        .unwrap_or_else(|| "-".to_string()),
                                )
                                .monospace()
                                .color(TEXT),
                            );
                            ui.label(
                                RichText::new(s.error.clone().unwrap_or_default())
                                    .size(11.0)
                                    .color(MUTED),
                            );
                            ui.end_row();
                        }
                    });
            });
    });

    if r.received == 0 {
        ui.add_space(8.0);
        ui.label(
            RichText::new(
                "100% 丢包：ICMP 可能被目标或中间设备限禁；建议用「端口探测」确认业务是否可达。",
            )
            .color(WARN)
            .size(12.5),
        );
    }
    ui.add_space(6.0);
    json_block(ui, "ping-json", r);
}

fn tcp_result_view(ui: &mut egui::Ui, r: &TcpResult) {
    let ok = r.connected > 0;
    stat_tiles(
        ui,
        &[
            (
                "连接成功 / 尝试",
                format!("{} / {}", r.connected, r.sent),
                Some(format!("{}:{}", r.target, r.port)),
                if ok { PASS } else { FAIL },
            ),
            (
                "成功率",
                format!("{:.1}%", r.success_percent),
                Some(r.address.clone()),
                if r.success_percent >= 99.9 {
                    PASS
                } else if ok {
                    WARN
                } else {
                    FAIL
                },
            ),
            (
                "平均握手",
                r.stats
                    .as_ref()
                    .map(|s| format!("{:.2} ms", s.avg_ms))
                    .unwrap_or_else(|| "-".to_string()),
                r.stats
                    .as_ref()
                    .map(|s| format!("min {:.2} / max {:.2} ms", s.min_ms, s.max_ms)),
                TEXT,
            ),
            (
                "抖动",
                r.stats
                    .as_ref()
                    .and_then(|s| s.jitter_ms)
                    .map(|j| format!("{j:.2} ms"))
                    .unwrap_or_else(|| "-".to_string()),
                None,
                TEXT,
            ),
        ],
    );

    if !r.attempts.is_empty() {
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.label(RichText::new("逐次握手时延（ms）").size(12.0).color(MUTED));
            ui.add_space(2.0);
            let vals: Vec<Option<f64>> = r.attempts.iter().map(|a| a.rtt_ms).collect();
            rtt_chart(ui, &vals);
        });
        ui.add_space(10.0);
    }

    card(ui, |ui| {
        egui::ScrollArea::vertical()
            .max_height(260.0)
            .show(ui, |ui| {
                egui::Grid::new("tcp-samples")
                    .striped(true)
                    .num_columns(4)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        for h in ["#", "结果", "握手 (ms)", "备注"] {
                            ui.label(RichText::new(h).size(11.5).color(MUTED).strong());
                        }
                        ui.end_row();
                        for a in &r.attempts {
                            ui.label(RichText::new(a.seq.to_string()).color(TEXT));
                            ui.label(
                                RichText::new(if a.success { "已连接" } else { "失败" })
                                    .color(if a.success { PASS } else { FAIL }),
                            );
                            ui.label(
                                RichText::new(
                                    a.rtt_ms
                                        .map(|v| format!("{v:.2}"))
                                        .unwrap_or_else(|| "-".to_string()),
                                )
                                .monospace()
                                .color(TEXT),
                            );
                            ui.label(
                                RichText::new(a.error.clone().unwrap_or_default())
                                    .size(11.0)
                                    .color(MUTED),
                            );
                            ui.end_row();
                        }
                    });
            });
    });

    if r.connected == 0 {
        ui.add_space(8.0);
        ui.label(
            RichText::new(
                "TCP 连接未建立：只说明端口没连上；请结合路由、防火墙策略、服务监听排查。",
            )
            .color(WARN)
            .size(12.5),
        );
    }
    ui.add_space(6.0);
    json_block(ui, "tcp-json", r);
}

fn dns_result_view(ui: &mut egui::Ui, r: &DnsResult) {
    let c = if r.success { PASS } else { FAIL };
    Frame::new()
        .fill(c.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, c.gamma_multiply(0.5)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                pill(
                    ui,
                    if r.success {
                        "解析成功"
                    } else {
                        "解析失败"
                    },
                    c,
                );
                ui.label(
                    RichText::new(format!("{} · {}", r.query, r.record_type))
                        .size(16.0)
                        .strong()
                        .color(TEXT),
                );
            });
            ui.label(
                RichText::new(if r.success {
                    if r.answers.is_empty() {
                        "解析成功，但该类型没有记录。".to_string()
                    } else {
                        format!("{} 条记录 · 耗时 {:.1} ms", r.answers.len(), r.elapsed_ms)
                    }
                } else {
                    r.error.clone().unwrap_or_else(|| "未知错误".to_string())
                })
                .size(13.0)
                .color(TEXT),
            );
            ui.label(
                RichText::new(format!(
                    "服务端：{} · 耗时 {:.1} ms",
                    if r.servers.is_empty() {
                        "（无）".to_string()
                    } else {
                        r.servers.join(", ")
                    },
                    r.elapsed_ms
                ))
                .size(11.5)
                .color(MUTED),
            );
        });

    if !r.answers.is_empty() {
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.label(RichText::new("记录值").size(12.0).color(MUTED));
            ui.add_space(2.0);
            for (i, a) in r.answers.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:>2}", i + 1))
                            .monospace()
                            .size(12.0)
                            .color(MUTED),
                    );
                    ui.add(
                        egui::Label::new(RichText::new(a).monospace().size(13.0).color(TEXT))
                            .wrap(),
                    );
                });
            }
        });
    }
    ui.add_space(6.0);
    json_block(ui, "dns-json", r);
}

fn https_result_view(ui: &mut egui::Ui, r: &HttpsResult) {
    let status_color_ = match r.status {
        Some(s) if s >= 500 => FAIL,
        Some(s) if s >= 400 => WARN,
        Some(_) if r.error.is_none() => PASS,
        _ => FAIL,
    };
    Frame::new()
        .fill(status_color_.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, status_color_.gamma_multiply(0.5)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&r.url).size(15.0).strong().color(TEXT));
                if let Some(status) = r.status {
                    pill(ui, &format!("HTTP {status}"), status_color_);
                } else if r.error.is_some() {
                    pill(ui, "请求失败", FAIL);
                }
            });
            if let Some(err) = &r.error {
                ui.add(egui::Label::new(RichText::new(err).size(13.0).color(TEXT)).wrap());
            } else {
                if let Some(final_url) = &r.final_url {
                    ui.label(
                        RichText::new(format!("最终 URL：{final_url}"))
                            .size(11.5)
                            .color(MUTED),
                    );
                }
            }
            let mut parts: Vec<String> = Vec::new();
            if let Some(v) = &r.http_version {
                parts.push(v.clone());
            }
            parts.push(format!("请求耗时 {:.1} ms", r.total_ms));
            if let Some(hs) = r.handshake_ms {
                parts.push(format!("TLS 握手 {hs:.1} ms"));
            }
            ui.label(RichText::new(parts.join(" · ")).size(11.5).color(MUTED));
        });

    if let Some(verified) = r.tls_verified {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            pill(
                ui,
                if verified {
                    "证书校验通过"
                } else {
                    "证书校验未通过"
                },
                if verified { PASS } else { FAIL },
            );
            if let Some(err) = &r.tls_error {
                ui.add(egui::Label::new(RichText::new(err).size(11.5).color(MUTED)).wrap());
            }
        });
    }

    if let Some(cert) = &r.cert {
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("TLS 证书").size(15.0).strong().color(TEXT));
                let days_color = if cert.days_remaining < 0 {
                    FAIL
                } else if cert.days_remaining <= 30 {
                    WARN
                } else {
                    PASS
                };
                pill(
                    ui,
                    &if cert.days_remaining < 0 {
                        format!("已过期 {} 天", -cert.days_remaining)
                    } else {
                        format!("剩余 {} 天", cert.days_remaining)
                    },
                    days_color,
                );
            });
            ui.add_space(4.0);
            kv_row(ui, "主体", &cert.subject);
            kv_row(ui, "颁发者", &cert.issuer);
            kv_row(
                ui,
                "有效期",
                &format!("{}  →  {}", cert.valid_from, cert.valid_until),
            );
            kv_row(ui, "序列号", &cert.serial);
            kv_row(
                ui,
                "SAN",
                &if cert.dns_names.is_empty() {
                    "（无）".to_string()
                } else {
                    cert.dns_names.join(", ")
                },
            );
        });
    }

    ui.add_space(6.0);
    json_block(ui, "https-json", r);
}

// ====================== 报告文件 ======================
fn report_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile)
            .join("Documents")
            .join("netdoctor")
            .join("reports");
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("reports")
}

fn short_path(p: &std::path::Path) -> String {
    let s = p.display().to_string();
    if s.chars().count() > 44 {
        let tail: String = s
            .chars()
            .rev()
            .take(40)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    } else {
        s
    }
}

fn open_report_dir() -> Result<(), String> {
    let dir = report_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建报告目录失败：{e}"))?;
    open_in_explorer(&dir)
}

fn open_in_explorer(path: &std::path::Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("无法打开资源管理器：{e}"))
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("打开文件夹仅支持 Windows".to_string())
    }
}

fn join_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
    }
}

impl DoctorUi {
    fn save_report(&mut self) {
        let Some(Ok(report)) = &self.job.outcome else {
            return;
        };
        let dir = report_dir();
        let stamp = Local::now().format("%Y%m%d-%H%M%S");
        let mut path = dir.join(format!("netdoctor-report-{stamp}.md"));
        let mut n = 1;
        while path.exists() {
            path = dir.join(format!("netdoctor-report-{stamp}-{n}.md"));
            n += 1;
        }
        match doctor::write_report(&path, report, report.port, report.count, report.timeout_ms) {
            Ok(()) => {
                self.saved_note = Some(format!("已导出：{}", path.display()));
                self.action_error = None;
                if let Some(Ok(r)) = &mut self.job.outcome {
                    r.report_file = Some(path.to_string_lossy().to_string());
                }
            }
            Err(err) => {
                self.saved_note = None;
                self.action_error = Some(format!("导出失败：{err:#}"));
            }
        }
    }
}

/// 开发/文档截图用：按当前 tab 预填并自动跑一次探测，结果出来后 GUI 会写 PNG 并退出。
fn start_screenshot_job(app: &mut App, ctx: &egui::Context, target: String) {
    match app.tab {
        Tab::Doctor => {
            app.doctor.target = target;
            app.doctor.count = 1;
            app.doctor.timeout_ms = 1500;
            let args = DoctorArgs {
                target: app.doctor.target.clone(),
                port: app.doctor.port,
                count: app.doctor.count,
                timeout_ms: app.doctor.timeout_ms,
                report: None,
                json: false,
            };
            spawn_job(ctx, &mut app.doctor.job, async move {
                let mut report = doctor::diagnose(&args)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                // 文档/README 截图使用脱敏数据：主机名与内网网关一律占位。
                report.hostname = "WORKSTATION".to_string();
                if let Some(local_step) = report.steps.iter_mut().find(|s| s.id == "local") {
                    local_step.summary =
                        "活动网卡 2 张；网关 192.168.1.1；DNS 192.168.1.1".to_string();
                    local_step.detail = serde_json::json!({"demo": true});
                }
                Ok(report)
            });
        }
        Tab::Ping => {
            app.ping.host = target;
            app.ping.count = 3;
            app.ping.timeout_ms = 1500;
            app.ping.interval_ms = 120;
            let host = app.ping.host.clone();
            let count = app.ping.count;
            let timeout_ms = app.ping.timeout_ms;
            let interval_ms = app.ping.interval_ms;
            spawn_job(ctx, &mut app.ping.job, async move {
                let addrs = util::resolve_host(&host, 0, &Family::Any)
                    .await
                    .map_err(|e| format!("{e:#}"))?;
                ping::probe(&host, addrs[0].ip(), count, timeout_ms, interval_ms)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
        }
        Tab::Tcp => {
            app.tcp.host = target;
            app.tcp.count = 3;
            app.tcp.timeout_ms = 1500;
            app.tcp.interval_ms = 120;
            let host = app.tcp.host.clone();
            let port = app.tcp.port;
            let count = app.tcp.count;
            let timeout_ms = app.tcp.timeout_ms;
            let interval_ms = app.tcp.interval_ms;
            spawn_job(ctx, &mut app.tcp.job, async move {
                tcp::probe(&host, port, count, timeout_ms, interval_ms, &Family::Any)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
        }
        Tab::Dns => {
            app.dns.name = target;
            app.dns.rtype = DnsType::A;
            app.dns.server = "223.5.5.5".to_string();
            app.dns.timeout_ms = 3000;
            let name = app.dns.name.clone();
            let timeout_ms = app.dns.timeout_ms;
            spawn_job(ctx, &mut app.dns.job, async move {
                dns::lookup(&name, DnsType::A, Some("223.5.5.5"), timeout_ms)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
        }
        Tab::Https => {
            app.https.target = target;
            app.https.timeout_ms = 5000;
            let target = app.https.target.clone();
            let timeout_ms = app.https.timeout_ms;
            spawn_job(ctx, &mut app.https.job, async move {
                https::probe(&target, timeout_ms)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
        }
        Tab::Iface | Tab::Reports | Tab::About => {}
    }
}
