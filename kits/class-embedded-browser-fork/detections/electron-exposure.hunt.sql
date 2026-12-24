-- Hunt: fleet inventory of embedded-Chromium apps with engine version below floor.
-- Splunk-style; adapt fields to your EDR/SWF. Run over software inventory,
-- not just browsers. The version strings come from the app's own metadata
-- (e.g. Electron version strings, CEF binary version, package.json).
--
-- Baseline: replace '146.0.7680.65' with the Chromium build your CURRENT
-- Electron release pins (see FORESIGHT.md; Electron 41 = Chromium 146.0.7680.65).

index=inventory (sourcetype=software OR sourcetype=winregistry)
  ("electron" OR "chromium embedded framework" OR "cef" OR "cefsharp")
| eval engine_version=coalesce(chromium_version, electron_version, cef_version)
| eval is_stale=if(engine_version != null AND engine_version < "146.0.7680.65", 1, 0)
| stats count by vendor, product, product_version, engine_version, is_stale
| sort -is_stale, -count

-- Second pass: apps with NO version metadata (blind spots — these are the
-- ones that hide stale engines; ask the vendor):
index=inventory (sourcetype=software) ("electron" OR "cef") engine_version=null
| stats count values(product) as products by vendor

-- Third pass: Electron apps running elevated (blast-radius question):
index=endpoint process_name=*.exe parent_process=*
  ("--type=renderer" OR "--type=gpu-process")
| eval elevated=if(user_category="admin" OR integrity_level="high", 1, 0)
| search elevated=1
| stats count values(process) as processes by host, user