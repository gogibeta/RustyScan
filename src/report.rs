use super::*;
pub fn open(p: &Path) {
    unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            wide("open".as_ref()).as_ptr(),
            wide(p.as_os_str()).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
    }
}
fn embed(data: &str) -> String {
    data.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}
impl Audit {
    pub fn report(&mut self, start: Instant) -> io::Result<()> {
        self.findings.sort_by_key(|x| match x[0].as_str() {
            "Match" => 0,
            "Review" => 1,
            "Change" => 2,
            _ => 3,
        });
        let (rss, cpu) = metric();
        let seconds = start.elapsed().as_secs_f64();
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1) as f64;
        let mut data = json!({"mode":self.mode,"when":date(),"count":self.db.len()+self.extra.len(),"scope":self.inventory.len(),"findings":self.findings,"profiles":self.profiles,
 "stats":[["File matches",self.matches],["Review",self.issues],["Changes",self.changes],["Files hashed",self.hashed],["Profiles",self.profiles.len()]],
 "coverage":[["File candidates",self.files],["File bytes hashed",fmtbytes(self.bytes)],["Archive entries",self.inner],["Expanded data",fmtbytes(self.expanded)],["Baseline items",self.inventory.len()],["Visible processes",self.processes],["Extensions",self.ext],["Cache ≥ 30 days",fmtbytes(self.old)],["Registry keys counted",self.reg],["Registry values counted",self.vals],["Registry access gaps",self.denied],["Read errors",self.errors],["Incomplete items",self.partial],["Cache files outside daily limits",self.limited],["Skipped by scope or size",self.skips],["Links and offline items",self.links],["Private paths excluded",self.sensitive],["Additional rows omitted",self.overflow]],
 "metrics":[format!("{seconds:.2} s elapsed"),format!("{cpu:.2} CPU s"),format!("{:.1}% average CPU",cpu*100.0/cores/seconds.max(0.001)),format!("{} peak working set",fmtbytes(rss))],
 "counts":{"errors":self.errors,"denied":self.denied,"partial":self.partial,"skipped":self.skips+self.limited,"omitted":self.overflow}});
        let bytes = serde_json::to_string(&data)?;
        let report = include_str!("report.html").replace("__RECORD__", &embed(&bytes));
        let (peak, _) = metric();
        data["peak_at_output_bytes"] = peak.into();
        for (ext, b) in [
            ("html", report.into_bytes()),
            ("json", serde_json::to_vec(&data)?),
        ] {
            let target = self.dir.join(format!("{}.{ext}", self.mode));
            if target.exists() && !normal(&fs::symlink_metadata(&target)?) {
                return Err(io::Error::other("Report target is a link"));
            }
            let tmp = self
                .dir
                .join(format!(".{}-{}-{ext}.tmp", self.mode, std::process::id()));
            use io::Write;
            let mut dst = fs::File::create_new(&tmp)?;
            dst.write_all(&b)?;
            drop(dst);
            fs::rename(tmp, target)?;
        }
        Ok(())
    }
}
#[test]
fn escaping() {
    assert!(!embed("</script>").contains('<'))
}
