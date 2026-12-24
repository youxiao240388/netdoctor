use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "正常",
            Status::Warn => "注意",
            Status::Fail => "异常",
            Status::Skip => "跳过",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Step {
    pub id: String,
    pub title: String,
    pub status: Status,
    /// 一句话说明，面向人阅读
    pub summary: String,
    /// 该步骤耗时（毫秒）
    pub elapsed_ms: f64,
    /// 结构化明细：各步骤字段不同，稳定保持为 JSON 对象
    pub detail: serde_json::Value,
}
