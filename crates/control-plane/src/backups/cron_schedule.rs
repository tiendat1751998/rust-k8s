//! Shared 5-field UTC cron schedule parser & next-fire calculator (`minute hour dom month dow`).
//!
//! Shared across `backups::policies`, `backups::scheduler`, `automation::playbooks`,
//! `automation::script_scheduler`, and `alerts::maintenance_windows`.

use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use common::ErrorCode;

use crate::error::AppError;

/// Parsed 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Debug, Clone)]
pub struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32],
    dom_wildcard: bool,
    month: [bool; 13],
    dow: [bool; 7],
    dow_wildcard: bool,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, AppError> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cron_expr must have exactly 5 whitespace-separated fields",
            ));
        }

        let mut minutes = [false; 60];
        let _min_wild = parse_cron_field(parts[0], 0, 59, &mut minutes)?;
        let mut hours = [false; 24];
        let _hour_wild = parse_cron_field(parts[1], 0, 23, &mut hours)?;
        let mut dom = [false; 32];
        let dom_wildcard = parse_cron_field(parts[2], 1, 31, &mut dom)?;
        let mut month = [false; 13];
        let _month_wild = parse_cron_field(parts[3], 1, 12, &mut month)?;
        let mut dow_raw = [false; 8];
        let dow_wildcard = parse_cron_field(parts[4], 0, 7, &mut dow_raw)?;
        let mut dow = [false; 7];
        dow.copy_from_slice(&dow_raw[..7]);
        dow[0] |= dow_raw[7];

        Ok(Self {
            minutes,
            hours,
            dom,
            dom_wildcard,
            month,
            dow,
            dow_wildcard,
        })
    }

    pub fn next_after(&self, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
        let mut cur = after
            .with_second(0)
            .and_then(|dt| dt.with_nanosecond(0))
            .unwrap_or(after)
            + Duration::minutes(1);

        for _day_step in 0..1500 {
            let m = cur.month() as usize;
            let d = cur.day() as usize;
            let wd = cur.weekday().num_days_from_sunday() as usize;
            let day_ok = self.month[m]
                && if !self.dom_wildcard && !self.dow_wildcard {
                    self.dom[d] || self.dow[wd]
                } else {
                    self.dom[d] && self.dow[wd]
                };

            if day_ok {
                let start_h = cur.hour() as usize;
                let mut start_min = cur.minute() as usize;
                for h in start_h..24 {
                    if !self.hours[h] {
                        start_min = 0;
                        continue;
                    }
                    for (min, &enabled) in self.minutes.iter().enumerate().skip(start_min) {
                        if enabled {
                            return cur
                                .date_naive()
                                .and_hms_opt(h as u32, min as u32, 0)
                                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                                .ok_or_else(|| {
                                    AppError::new(ErrorCode::InternalError, "cron time overflow")
                                });
                        }
                    }
                    start_min = 0;
                }
            }

            cur = (cur + Duration::days(1))
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|ndt| DateTime::from_naive_utc_and_offset(ndt, Utc))
                .ok_or_else(|| AppError::new(ErrorCode::InternalError, "cron calendar overflow"))?;
        }

        Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron_expr does not fire within 1500 days",
        ))
    }
}

fn parse_cron_field(
    field: &str,
    min: usize,
    max: usize,
    out: &mut [bool],
) -> Result<bool, AppError> {
    let trimmed = field.trim();
    if trimmed == "*" {
        out[min..=max].fill(true);
        return Ok(true);
    }

    for part in trimmed.split(',') {
        let (range_str, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<usize>().map_err(|_| {
                    AppError::new(ErrorCode::InvalidInput, "invalid cron step value")
                })?;
                if step == 0 {
                    return Err(AppError::new(
                        ErrorCode::InvalidInput,
                        "cron step must be >= 1",
                    ));
                }
                (r, step)
            }
            None => (part, 1),
        };

        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let start = parse_cron_num(a, min, max)?;
            let end = parse_cron_num(b, min, max)?;
            if start > end {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "cron range start exceeds end",
                ));
            }
            (start, end)
        } else {
            let val = parse_cron_num(range_str, min, max)?;
            (val, val)
        };

        let mut cur = start;
        while cur <= end {
            out[cur] = true;
            cur += step;
        }
    }

    if !out[min..=max].iter().any(|&v| v) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cron field selects no valid values",
        ));
    }
    Ok(false)
}

fn parse_cron_num(raw: &str, min: usize, max: usize) -> Result<usize, AppError> {
    let v = raw
        .parse::<usize>()
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid cron numeric field"))?;
    if v < min || v > max {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("cron value {v} out of range {min}..={max}"),
        ));
    }
    Ok(v)
}

pub fn validate_cron_expr(raw: &str) -> Result<CronSchedule, AppError> {
    CronSchedule::parse(raw)
}

pub fn next_cron_after(raw: &str, after: DateTime<Utc>) -> Result<DateTime<Utc>, AppError> {
    CronSchedule::parse(raw)?.next_after(after)
}
