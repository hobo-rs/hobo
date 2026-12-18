use crate::ui::{Output, clean};
use anyhow::{Result, bail, ensure};
use console::{Key, Term};
use std::io::{self, Write};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub fn input(prompt: &str) -> Result<String> {
    eprint!("{prompt} ");
    io::stderr().flush()?;
    let mut text = String::new();
    ensure!(io::stdin().read_line(&mut text)? > 0, "cancelled");
    Ok(text.trim().to_owned())
}

pub(crate) fn shorten(text: &str, columns: usize) -> String {
    if text.width() <= columns {
        return text.to_owned();
    }
    let chars = text.graphemes(true).collect::<Vec<_>>();
    let mut left = 0;
    let mut right = chars.len();
    let mut width = 1;
    while left < right {
        let start = left <= chars.len() - right;
        let segment = if start { chars[left] } else { chars[right - 1] };
        width += segment.width();
        if width > columns {
            break;
        }
        if start { left += 1 } else { right -= 1 }
    }
    format!("{}…{}", chars[..left].concat(), chars[right..].concat())
}

impl Output {
    pub fn select(&self, title: &str, options: &[String], default: usize) -> Result<usize> {
        ensure!(self.interactive(), "selection requires a terminal");
        ensure!(default < options.len(), "invalid selection");
        let term = Term::stderr();
        let (height, width) = term.size();
        let items = options.iter().map(|v| clean(v)).collect::<Vec<_>>();
        if !self.decorated()
            || self.no_motion
            || width < 60
            || height < 12
            || title.width() + 4 > usize::from(width)
        {
            eprintln!("{title}");
            for (i, s) in items.iter().enumerate() {
                eprintln!("  {}. {s}", i + 1);
            }
            loop {
                let answer = input(&format!(
                    "Select 1-{} [{}] or q to cancel",
                    items.len(),
                    default + 1
                ))?;
                if answer.is_empty() {
                    return Ok(default);
                }
                ensure!(answer != "q" && answer != "\x1b", "cancelled");
                if let Ok(v) = answer.parse::<usize>()
                    && (1..=items.len()).contains(&v)
                {
                    return Ok(v - 1);
                }
                eprintln!("Enter a number from 1 to {} or q to cancel.", items.len());
            }
        }
        let mut index = default;
        let guide = self.muted("│");
        loop {
            eprintln!("{}  {title}", self.accent("◆"));
            let count = items.len().min(7);
            let first = index.saturating_sub(count - 1);
            for (i, text) in items.iter().enumerate().skip(first).take(count) {
                let row = shorten(text, width as usize - 9);
                if index == i {
                    eprintln!("{guide}  {}", self.accent(&format!("› {row}")));
                } else {
                    eprintln!("{guide}    {row}");
                }
            }
            eprintln!(
                "{}",
                self.muted(&format!(
                    "└  ↑↓ move   Enter select   Esc cancel   {}/{}",
                    index + 1,
                    items.len()
                ))
            );
            let key = term.read_key_raw()?;
            if term.size() != (height, width) {
                bail!("terminal resized; retry selection")
            }
            term.clear_last_lines(count + 2)?;
            match key {
                Key::ArrowUp | Key::Char('k') => index = (index + items.len() - 1) % items.len(),
                Key::ArrowDown | Key::Char('j') => index = (index + 1) % items.len(),
                Key::Enter => {
                    eprintln!(
                        "{}  {title}  {}  {}",
                        self.muted("◇"),
                        self.muted("/"),
                        self.accent(&items[index])
                    );
                    return Ok(index);
                }
                Key::CtrlC | Key::Escape | Key::Char('q') => bail!("cancelled"),
                Key::Unknown => bail!("unsupported terminal; retry with --plain"),
                _ => {}
            }
        }
    }
    pub fn confirm(&self, title: &str) -> Result<bool> {
        Ok(self.select(title, &["Cancel".into(), "Approve".into()], 0)? == 1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grapheme_safe() {
        for width in [40, 64, 80, 120] {
            let text = format!("项目{}路径", "e\u{301}界".repeat(80));
            let short = shorten(&text, width);
            assert!(short.width() <= width && short.starts_with("项目") && short.ends_with("路径"));
            assert!(!short.contains("…\u{301}"));
        }
    }
}
