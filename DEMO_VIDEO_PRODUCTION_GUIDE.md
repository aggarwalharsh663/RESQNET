# RESQNET — 1:54 Demo Video Production Guide

**Format:** `1920 × 1080` · `30 fps` · `MP4 (H.264)` · **Total Runtime:** `1:54` (safe buffer under the 2:00 cap)  
**Audio:** Music + subtle SFX only — **no voiceover, no narration** (100% readable on mute).  
**Safety rule:** Keep a small **`Simulation only: synthetic data`** badge pinned in the top-right corner of every demo scene. Never claim diagnosis, triage, auto-dispatch, or lives saved.

---

## 1. Concept

**“The Golden-Hour Relay.”** A calm, high-trust civic-tech product film built for IIT Madras judges and emergency-response stakeholders—not an action trailer. Every frame treats information like a baton passing cleanly from witness → operator → responder → hospital, mirroring RESQNET’s own crisp console aesthetic so motion graphics dissolve seamlessly into the real UI recordings.

- **Mood:** Serious, methodical, transparent, quietly urgent.
- **Color Palette (matched 1:1 to RESQNET UI):** `#1B1E22` Slate Dark (backgrounds & timeline), `#2A2D33` Panel Charcoal, `#E9EAE6` Warm Off-White (contrast frames), `#F6C500` Amber (attention, active state, review), `#106B47` Signal Green (verified, acknowledged), `#D9263A` Emergency Red (`CALL 112` & `STALLED` only), `#8A8F96` Steel Grey (metadata).
- **Typography:** Clean geometric/system sans (`Inter` or `Segoe UI` / `Roboto` fallback) — Bold uppercase for kinetic headlines (`72–96 px`), Semibold for UI callouts (`28–36 px`), Regular for subtitle captions (`34 px`, max 2 lines).

---

## 2. Scene-by-Scene Storyboard (`0:00 – 1:54`)

> **Persistent Overlay (Scenes 3–9):** `Simulation only: synthetic data` pill (top-right, `#1B1E22` @ 85% opacity, `#F6C500` dot) + thin bottom progress ribbon (`Received > Under review > Coordinating > Assigned > En route > Arrived > Acknowledged`) lighting up step by step.

| Scene | Time | Visual | Animation | On-screen text | Music / SFX cue |
|---|---|---|---|---|---|
| **1. Hook — The Broken Hour** | `0:00–0:14` (14 s) | Dark `#1B1E22` canvas. Giant stat counter fades in, then splits into 4 disconnected nodes (`Witness`, `Operator`, `Responder`, `Hospital`) with frayed dashed lines snapping apart. | Animated number roll-up (`0 → 1,72,890`); line-draw break effect; subtle camera drift outward. | `1,72,890` / `Road deaths in India, 2023 (MoRTH)` · Subtitle: *“Inside the golden hour, information breaks between the first call and care.”* · Small chips: `No shared record` · `No named owner` · `No visible status` | **Intro:** Low pulsing sub-bass pad fades in (`-18 dB`). Soft dry tick on each chip; faint muted line-snap SFX on break. |
| **2. Title & Solution** | `0:14–0:26` (12 s) | The 4 disconnected nodes magnetically align around a single glowing amber record card (`RQ-1042`). Morphs into the RESQNET wordmark beside `ERSS 112`. | Shape morph (4 dots → 1 central card); data-flow pulses connecting all 4 roles; kinetic wordmark reveal. | **RESQNET** — *Intelligent crash response & emergency care network* · **“Not another SOS button. The crash hand-off that is owned and acknowledged.”** · Small note: *Human-led coordination layer beside ERSS 112.* | **Build starts:** Warm minimal synth pulse enters at `0:16`. Crisp magnetic lock *thud* at `0:20`. |
| **3. Feature 1 — Witness SOS** | `0:26–0:42` (16 s) | Real UI recording of the **Witness** tab framed inside a clean 3D-angled phone mockup on `#E9EAE6`. Zoom pulses onto the red `CALL 112 NOW` button, GPS/accuracy fields, landmark, callback `+919800000021`, incident type, consent checkbox, then the green `RQ-1042` receipt. | Slight 3D parallax tilt → straightens for form click; red focus ring draws around `CALL 112 NOW`; amber pointer highlights; progress ribbon lights **`Received`**. | Callouts: `CALL 112 stays on top — never blocked` · `GPS + accuracy + landmark fix` · `Optional photo/voice with consent` · `Case RQ-1042 · Live status` | Clean UI tap SFX per click; gentle soft chime when `RQ-1042` receipt appears. |
| **4. Feature 2 — Operator Review** | `0:42–0:59` (17 s) | Real UI recording of **Operator** tab: click `Start review`, watch disabled `Approve` button pulse/refuse, check `Callback verified`, `Location confirmed`, `Duplicate check`, click `Approve`, pick `SIM-07`, click `Send responder task`. Dark right-hand timeline highlights each new row. | Split-zoom (left: checklist; right: timeline rail); drawn-in green checkmarks; shake micro-motion on blocked `Approve`; ribbon lights **`Under review` → `Coordinating`**. | Callouts: `Named human owner: Operator 02` · `Approve refused until all 3 checks are done` · `Every step records actor + time` · Subtitle: *“Human checks before any task is sent.”* | Subtle muted *bump* on blocked Approve; 3 ascending soft marimba ticks on checks; warm click on `Send responder task`. |
| **5. Feature 3 — Duplicates & Rate Limit** | `0:59–1:10` (11 s) | Quick real UI cut: Operator clicks `Load 2 demo reports` → amber duplicate banner appears → modal selects target and clicks `Merge duplicate`. Corner inset graphic shows `3 / number / 10 min` rate-limit shield. | Smooth card slide-in; animated 300 m radar ring diagram (drawn SVG overlay) + `15 min` badge; kinetic shield counter `1 · 2 · 3 · Blocked`. | `Duplicate alert: within 300 m & 15 min` · `Human decides to merge` · `Rate limit: 3 reports / number / 10 min` | Soft radar ping; crisp modal close click; restrained low *stop* tone on rate-limit graphic. |
| **6. Feature 4 — Responder View** | `1:10–1:22` (12 s) | Real UI recording of **Responder** tab as `SIM-07`: `Accept` → `En route` → `Arrived`. Brief 2-second split-cut switching dropdown to `SIM-03` showing `"No tasks for this responder."` | Horizontal slide transition between `SIM-07` and `SIM-03`; lock icon draws over `SIM-03`; ribbon lights **`Assigned` → `En route` → `Arrived`**. | `SIM-07: Accept → En route → Arrived` · `Role-scoped view` · `SIM-03 cannot see this task` | **Peak energy begins:** Steady rhythmic percussion layer adds crisp forward momentum. Clean switch *whoosh* on `SIM-03` cut. |
| **7. Feature 5 — Hospital Hand-off** | `1:22–1:33` (11 s) | Real UI recording of **Operator** clicking `Send facility summary`, cutting to **Facility** tab (`City Hospital ED (simulated)`). Highlight structured summary, subtle red strikethrough badge over hidden phone number, then click `ACKNOWLEDGE RECEIPT`. | Focus zoom onto `ACKNOWLEDGE RECEIPT`; green ripple on click; ribbon completes **`Acknowledged`** (all 7 steps lit). | `Structured summary · Phone number NOT shared` · **`ACKNOWLEDGE RECEIPT`** · Subtitle: *“Confirms summary received — not patient acceptance or triage.”* | Clear harmonic resolution chime (two-note major interval) on `ACKNOWLEDGE RECEIPT`. |
| **8. Feature 6 — Failure Path (`STALLED`)** | `1:33–1:42` (9 s) | Fast-mode (`RESQNET_FAST=1`) real UI recording of a second case sent to `SIM-03`. Compressed radial timer ring sweeps `20 s (demo) / 3 min (default)` → case pill flips amber→red **`STALLED`**, returns to `Operator 02` → `Escalate` modal with typed reason → re-send. | Circular countdown arc sweep; red border pulse on `STALLED`; arrow path curves back to `Operator 02`. | `No acceptance in 3 min (20 s demo)` → **`STALLED`** · `Returns to named operator` · `Reason required to Escalate & re-send` · Small chips: `Declined · Unreachable · No ack — nothing closes silently` | **Tension dip:** Beat drops out briefly; ticking clock pulse during sweep; single firm alert tone (not siren) on `STALLED`; beat resolves on Escalate. |
| **9. Feature 7 — Proof, Audit & Metrics** | `1:42–1:49` (7 s) | Real UI recording of **Audit & metrics** tab (scroll/filter + JSON export flash) framed with 6 clean animated KPI tiles overlaying the top half. | Animated count-up tiles popping in sequentially; light sweep across audit table rows. | `2/2` complete · `2 min` review latency · `1 min` hospital ack latency · `24/24` events attributed · `1/1` exceptions followed up · `0` closed silently · Small badge: *Synthetic run + 1 injected failure · Python + SQLite · 13 tests (historical storyboard; current repo requires `cryptography==51.0.1` and has 182 tests)* | Music opens into warm resolved chords; subtle ascending shimmer on `0 silently closed`. |
| **10. Close — Roadmap & Team** | `1:49–1:54` (5 s) | Clean `#1B1E22` end slate. Horizontal 3-node roadmap (`Phase 1 Sandbox ✓` → `Phase 2 Tabletop` → `Phase 3 Approved pilot · Chennai ORR`) above team credits and event line. | Smooth fade-up stagger; gentle final hold for 1.5 s before clean fade to black. | **RESQNET** · *Roadmap: Sandbox (done) → Tabletop → Approved pilot only after written approval, privacy review & safety sign-off* · *Proposed corridor: Chennai Outer Ring Road* · **Harikeerth S · Kaavy Agarwal · Harsh Aggarwal** · *Road Safety Hackathon · IIT Madras · Theme 03* | **Resolution:** Final warm chord rings out and decays cleanly to silence by `1:54.0`. |

---

## 3. Screen-Recording Shot List (Exact Clicks & Inputs)

### Pre-recording setup
1. **Start server in fast demo mode:**
   ```bash
   # macOS / Linux
   RESQNET_FAST=1 python3 server.py

   # Windows PowerShell
   $env:RESQNET_FAST="1"; py server.py
   ```
   *(Or double-click `start.bat` with `fast` argument: `start.bat fast`)*
2. Open **http://127.0.0.1:8000** in Chrome/Edge at **`1920 × 1080`**, browser zoom **`110%`**, press **`F11`** (clean chrome-free capture) or crop out browser tabs/bookmarks.
3. Record with **OBS Studio** (`1920×1080`, `30 fps`, MP4/MKV, cursor visible, **mic muted**).

### Shots to capture in order

| Shot # | Scene used | Exact actions & inputs | Target raw clip |
|---|---|---|---|
| **Shot A** | Scene 3 (Witness) | On **1 · Witness**: pause 1.5 s over `CALL 112 NOW` button → click **`Use demo location`** (`12.9165`, `80.1006`, `8`, `ORR near Vandalur interchange`) → enter Callback **`+919800000021`** → keep Incident **`Road crash`** → check *“I agree to share a photo or voice note later”* → click **`SUBMIT REPORT`** → hold 3 s on green **`RQ-1042`** receipt. | ~20 s |
| **Shot B** | Scene 4 (Operator) | Switch to **2 · Operator** → click **`RQ-1042`** → click **`Start review`** → hover over disabled **`Approve`** (1 s) → click **`Callback verified`** → click **`Location confirmed`** → click **`Duplicate check`** → click **`Approve`** → select **`SIM-07`** → click **`Send responder task`** → pause 2 s with timeline visible. | ~22 s |
| **Shot C** | Scene 6 (Responder) | Switch to **3 · Responder** (`SIM-07`) → click **`Accept`** → pause 1 s → click **`En route`** → pause 1 s → click **`Arrived`** → switch dropdown to **`SIM-03`** → hold 2 s on *“No tasks for this responder.”* | ~15 s |
| **Shot D** | Scene 7 (Hospital) | Switch to **2 · Operator** → select **`City Hospital ED (simulated)`** → click **`Send facility summary`** → switch to **4 · Facility** (`City Hospital ED`) → hover slowly over summary fields (showing no phone number) → click **`ACKNOWLEDGE RECEIPT`** → hold 2 s. | ~15 s |
| **Shot E** | Scene 8 (Failure Path) | Switch to **1 · Witness** → submit a 2nd report (`Use demo location`, callback **`+919800000055`**, `Two-wheeler crash`) → in **2 · Operator**, approve it and click **`Send responder task`** to **`SIM-03`** → **wait 22 seconds** without touching Responder tab until pill turns red **`STALLED`** → click **`Escalate`**, type **`no acceptance; approved fallback notified`**, click **`Confirm`** → re-send to **`SIM-07`**. *(Speed up the 20 s wait to ~4 s in edit!)* | ~35 s raw (cut to 9 s) |
| **Shot F** | Scene 5 (Duplicates) | In **2 · Operator**, click **`Load 2 demo reports`** → select the new duplicate case showing the amber duplicate alert → click **`Merge duplicate`** → select target in modal, type **`same crash`**, click **`Confirm`**. | ~12 s |
| **Shot G** | Scene 9 (Audit) | Switch to **Audit & metrics** → hold 2 s on KPI tiles → type **`RQ-1042`** in the filter box → clear filter → click **`Download audit log (JSON)`**. | ~10 s |

> **Tip:** Shots A–G give ~2 minutes of crisp, clean real UI footage, which trims tightly into ~72 seconds inside the `1:54` final edit. Record `Shot F` right after `Shot D` or `Shot E` (or restart server fresh between clean takes so `RQ-1042` stays clean).

---

## 4. Music, Sound Design & Mix Plan

### Recommended royalty-free score
- **Track:** *“Digital Minimalism”* or *“Corporate Tech Ambient”* (instrumental, ~105–112 BPM, no vocals)
- **Recommended verified sources & licenses:**
  - **Pixabay Music** — e.g., search `minimal ambient tech corporate` (Pixabay Content License: free for commercial & non-commercial hackathon submissions, no attribution required).
  - **Alternative:** **YouTube Audio Library** — *“Subway Dreams”* or *“Dreaming Blue”* by Dan Henig / ambient minimalist instrumental (YouTube Audio Library License: free to use).
  - **Alternative:** **Mixkit** — *“Tech House Vibes” / “Minimal Ambient”* (Mixkit Free Music License).

*(Pick one clean track with a calm intro, gentle mid-track pulse, brief break/drop option around `1:33`, and clean 3-second fade-out.)*

### Audio phase map
- **`0:00–0:15` (Intro):** Filtered low pad only.
- **`0:16–1:10` (Build):** Light pulse enters; steady, confident, never frantic.
- **`1:10–1:33` (Peak):** Full groove / rhythmic layer carries Responder & Hospital hand-off.
- **`1:33–1:42` (Tension dip):** High-pass or mute drums briefly for `STALLED` timer, re-enter on Escalate.
- **`1:42–1:54` (Resolution):** Clean harmonic release, smooth fade to silence at `1:54.0`.

### SFX cues (keep subtle and crisp)
- Soft UI tap (muted click, `20–40 ms`) on real button presses.
- Faint soft pop/chime for `RQ-1042` receipt and `ACKNOWLEDGE RECEIPT`.
- Brief muted *bump* for blocked `Approve`.
- Quiet mechanical tick during `20 s` STALLED timer sweep + single low bell tone on `STALLED`.
- **No sirens, no glass breaks, no crash sounds.**

### Mix targets
- **Music bed:** `-16 dB` to `-14 dB` peak (dip to `-20 dB` during `1:33–1:42` STALLED moment).
- **SFX layer:** `-18 dB` to `-12 dB` (crisp, never louder than music peaks).
- **Master loudness target:** **`-14 LUFS`** integrated · **True Peak:** **`-1.0 dBTP`**.

---

## 5. Step-by-Step Editing Guide (CapCut & DaVinci Resolve)

### Timeline track stack (bottom → top)
1. **A2 — SFX track** (UI clicks, chimes, ticks, STALLED tone)
2. **A1 — Music track** (trimmed to `1:54.0`, keyframed volume dip at `1:33`)
3. **V1 — Background canvas** (solid `#1B1E22` Dark / `#E9EAE6` Off-White depending on scene)
4. **V2 — Screen recordings** (Shots A–G, scaled `100%–135%`, masked rounded corners `16 px` radius + subtle drop shadow)
5. **V3 — Motion callouts & highlights** (amber `#F6C500` / green `#106B47` / red `#D9263A` stroke rectangles, arrows, checkmarks, radar ring)
6. **V4 — Persistent overlays** (`Simulation only: synthetic data` badge top-right + 7-step progress ribbon bottom)
7. **V5 — Titles & subtitles** (headlines + clean subtitle bar for phrases > 5 words)

### Key transitions & effects
- **Scene transitions:** Clean `0.25–0.35 s` smooth slide or cross-dissolve (`Ease Out`). Avoid flashy glitches, spins, or lens flares.
- **Screen zoom:** Smooth keyframed `Scale` (`100% → 128%`) + `Position` pan over `0.4 s` with ease curves onto active buttons (`CALL 112`, `Approve`, `ACKNOWLEDGE RECEIPT`, `STALLED`).
- **Time-lapse (`Shot E`):** Speed-ramp the 20-second waiting period (`500%`–`600%`) with an animated radial timer overlay so viewers feel the wait without losing pacing.
- **Phone mockup (`Shot A`):** Drop shadow + subtle `Y`-rotation tilt (`-6° → 0°`) in DaVinci Fusion / CapCut Basic 3D or frame PNG overlay.

### Subtitle styling (for any phrase > 5 words)
- **Font:** `Inter` / `Segoe UI` Regular or Medium, **`32–36 px`** (at 1080p)
- **Color:** `#FFFFFF` text inside a subtle `#1B1E22` pill background (`82%` opacity, `12 px` padding, `8 px` radius)
- **Placement:** Centered horizontally, **`64 px` above the bottom progress ribbon** (never covering UI action buttons).
- **Duration:** Hold at least `2.2 s` per caption so muted viewers never rush.

### Export settings
| Setting | Value |
|---|---|
| Format / Container | **MP4** |
| Codec | **H.264** (`High Profile`) |
| Resolution | **1920 × 1080** |
| Frame Rate | **30 fps** (constant) |
| Video Bitrate | **12–16 Mbps** (CBR or VBR 2-pass) |
| Audio | **AAC · 48 kHz · 320 kbps · Stereo** |
| Loudness | **-14 LUFS** (`-1.0 dBTP` ceiling) |
| Filename | `RESQNET_Demo_IITMadras_Theme03.mp4` |

---

## 6. Pre-Submission Checklist

- [ ] **Total duration is under `2:00`** (target `1:50–1:55`; confirm exact file length in media player properties before uploading).
- [ ] **Resolution & frame rate:** `1920×1080`, `30 fps`, `.mp4`, plays smoothly from start to finish.
- [ ] **Watch once completely on MUTE** — every single feature, button, error state, and metric is 100% understandable without sound.
- [ ] **`Simulation only: synthetic data` tag** is clearly visible in every demo UI scene.
- [ ] **All 7 required features appear:**
  - [ ] Witness SOS (`CALL 112 NOW` always on top, GPS + accuracy, landmark, callback, type, consent, `RQ-1042` receipt)
  - [ ] Operator console (`Start review`, 3 checks, refused `Approve`, `SIM-07` task, actor/time timeline)
  - [ ] Duplicate detection (`300 m`, `15 min`, human `Merge duplicate`) + rate limit (`3 / number / 10 min`)
  - [ ] Responder view (`SIM-07`: Accept → En route → Arrived; `SIM-03` cannot see it)
  - [ ] Hospital view (phone number NOT shared, `ACKNOWLEDGE RECEIPT` = receipt only)
  - [ ] Failure path (`STALLED` after 3 min / 20 s demo, returns to named operator, reason required to Escalate & re-send, nothing closes silently)
  - [ ] Audit & metrics tab (who/when/why log, JSON export, process metrics)
- [ ] **Numbers audit — NO numbers beyond these approved facts:**
  - `1,72,890` road deaths in 2023 (MoRTH)
  - `300 m` / `15 min` duplicate detection
  - `3` reports per number per `10 min`
  - `3 min` timeout (`20 s` in demo mode)
  - `2/2` reports complete · `2 min` review latency · `1 min` hospital ack latency · `24/24` events attributed · `1/1` exceptions followed up · `0` cases closed silently
  - `13` automated tests *(note: matches your project fact sheet)*
- [ ] **No prohibited claims:** Never implies diagnosis, triage, auto-dispatch, or lives saved.
- [ ] **Audio check:** Clean `-14 LUFS`, no clipping, no harsh sirens, smooth ending fade-out before `2:00`.
- [ ] **Google Drive sharing:** Upload MP4 → Share → **“Anyone with the link can view”** → test opening the link in an **Incognito window** before pasting into the hackathon portal.
