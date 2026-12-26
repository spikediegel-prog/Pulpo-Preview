"""Native presentation only: no service, canonical state or credential access."""
from __future__ import annotations

from pathlib import Path
import time

from . import evidence_tuning as tuning
from .control_center_theme import PALETTE, configure, surface


PAGES = ("Overview", "Connections", "Governance", "Activity", "Evidence", "Sextant", "System")


def profile_observation(profile):
    """Explain the existing resolver's fallback, without writing or repairing."""
    try:
        document = tuning._read_profile(Path(profile))
        return "Recorded", f"Saved choice: {document['settings']['workers']} evidence workers."
    except FileNotFoundError:
        return "Unknown", "No saved profile. Complete serial collection is the default."
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return "Unknown", ("Profile unavailable, invalid or stale. Complete serial fallback is active. "
                           "Recheck the path and permissions, then explicitly save a validated setting.")


class StatusRow:
    """Expandable text-first state; gradient positions are discrete, not scores."""
    def __init__(self, parent, name, detail, open_page):
        self.name, self.state, self.expanded = name, "Unknown", False
        self.frame, border = surface(parent)
        self.frame.pack(fill="x", pady=(0, 7))
        content = ttk.Frame(border, style="Card.TFrame", padding=(12, 10))
        content.pack(fill="both", expand=True)
        self.header = ttk.Frame(content, style="Card.TFrame")
        self.header.pack(fill="x")
        self.header.columnconfigure(2, weight=1)
        self.button = ttk.Button(self.header, text="▸ " + name, style="Row.TButton", width=13, command=self.toggle)
        self.button.grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.bar = tk.Canvas(self.header, width=140, height=23, highlightthickness=0, background=PALETTE["surface"])
        self.bar.grid(row=0, column=1, padx=(0, 14))
        self.summary = ttk.Label(self.header, text="Unknown · No observations", style="Card.TLabel",
                                 justify="left", wraplength=470)
        self.summary.grid(row=0, column=2, sticky="ew")
        self.body = ttk.Frame(content, style="Card.TFrame", padding=(8, 10))
        self.detail = ttk.Label(self.body, text=detail, style="Card.TLabel", justify="left", wraplength=720)
        self.detail.pack(fill="x")
        if open_page is not None:
            ttk.Button(self.body, text=f"Open {name.lower()}", command=open_page).pack(anchor="w", pady=(10, 0))
        self.bar.bind("<Configure>", lambda event: self.draw())
        self.frame.bind("<Configure>", self._resize)

    def toggle(self):
        self.expanded = not self.expanded
        self.button.configure(text=("▾ " if self.expanded else "▸ ") + self.name)
        if self.expanded:
            self.body.pack(fill="x")
        else:
            self.body.pack_forget()

    def update(self, state, summary, detail=None):
        if state not in ("Unknown", "Normal", "Elevated", "Attention"):
            raise ValueError("Unsupported status state")
        self.state = state
        self.summary.configure(text=summary)
        if detail is not None:
            self.detail.configure(text=detail)
        self.draw()

    def draw(self):
        self.bar.delete("all")
        width = max(1, self.bar.winfo_width())
        if self.state == "Unknown":
            self.bar.create_rectangle(0, 8, width, 15, fill="#DED9E5", outline="")
            return
        stops = ((195, 70, 86), (210, 149, 53), (37, 132, 93))
        for x in range(width):
            position = x / max(1, width - 1) * 2
            left = min(1, int(position))
            mix = position - left
            color = "#" + "".join(f"{int(a + (b - a) * mix):02x}" for a, b in zip(stops[left], stops[left + 1]))
            self.bar.create_line(x, 8, x, 15, fill=color)
        marker = {"Attention": .05, "Elevated": .5, "Normal": .95}[self.state] * width
        self.bar.create_rectangle(marker - 3, 3, marker + 3, 20, fill=PALETTE["text"], outline=PALETTE["surface"], width=2)

    def _resize(self, event):
        narrow = event.width < 650
        if narrow:
            self.summary.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(7, 0))
        else:
            self.summary.grid(row=0, column=2, columnspan=1, sticky="ew", pady=0)
        self.summary.configure(wraplength=max(220, event.width - (35 if narrow else 340)))
        self.detail.configure(wraplength=max(220, event.width - 50))


class ControlCenter:
    """A lightweight shell around the existing local tuning actions."""

    def __init__(self, root, profile):
        # Keep profile diagnostics importable on CLI-only Ubuntu installations.
        global tk, ttk
        import tkinter as tk
        from tkinter import ttk
        self.root, self.profile = root, Path(profile)
        self.labels = []
        self.current = None
        self.resource_observation = None
        self.source_reads = {}
        self.source_success_reads = {}
        self.source_test_labels = {}
        self.source_machine_labels = {}
        self.compact_source_context = False
        from .setup_readiness import is_wsl
        self.wsl_clarity = is_wsl()
        self.root.title("Pulpo Control Center — Preview")
        self.root.geometry("1200x900")
        self.root.minsize(640, 600)
        self.root.configure(background=PALETTE["background"])
        configure(root)

        self.sidebar = tk.Frame(root, background=PALETTE["sidebar"], padx=12, pady=20)
        self.sidebar.pack(side="left", fill="y")
        tk.Label(self.sidebar, text="PULPO", foreground="#FFFFFF", background=PALETTE["sidebar"],
                 font=("TkDefaultFont", 19, "bold"), anchor="w").pack(fill="x", pady=(0, 2))
        tk.Label(self.sidebar, text="CONTROL CENTER\nPreview • Local window", justify="left",
                 foreground=PALETTE["sidebar_text"], background=PALETTE["sidebar"],
                 font=("TkDefaultFont", 9)).pack(anchor="w", pady=(0, 24))
        self.navigation = {}
        for number, name in enumerate(PAGES, 1):
            button = ttk.Button(self.sidebar, text=name, style="Nav.TButton",
                                command=lambda page=name: self.show(page), takefocus=True)
            button.pack(fill="x", pady=3)
            self.navigation[name] = button
            root.bind(f"<Alt-Key-{number}>", lambda event, page=name: self.show(page, focus=True))
        branding = tk.Frame(self.sidebar, background=PALETTE["sidebar"])
        branding.pack(side="bottom", fill="x", pady=(8, 12))
        self.sidebar_logo_images = {}
        self.sidebar_logo_size = None
        self.sidebar_logo = tk.Label(branding, background=PALETTE["sidebar"], borderwidth=0, takefocus=False)
        try:
            for size in (96, 128):
                self.sidebar_logo_images[size] = tk.PhotoImage(
                    master=root, file=str(Path(__file__).with_name("assets") / f"pulpo-badge-{size}.png"))
            self.sidebar_logo.pack(pady=(0, 10))
            self.sidebar.bind("<Configure>", self._resize_sidebar_logo, add="+")
        except tk.TclError:
            pass  # Decorative branding must not prevent diagnostics from opening.
        root.bind("<Destroy>", self._release_sidebar_logo, add="+")
        tk.Label(branding, text="Intelligence proposes.\nGovernance disposes.", justify="left",
                 foreground=PALETTE["sidebar_text"], background=PALETTE["sidebar"],
                 font=("TkDefaultFont", 9)).pack(anchor="w")

        self.main = ttk.Frame(root, padding=(24, 20))
        self.main.pack(fill="both", expand=True)
        header_shadow, header_border = surface(self.main, dark=True)
        header_shadow.pack(fill="x")
        header = ttk.Frame(header_border, style="Header.TFrame", padding=(18, 14))
        header.pack(fill="both", expand=True)
        self.page_title = ttk.Label(header, style="HeaderTitle.TLabel")
        self.page_title.pack(anchor="w")
        self.page_caption = ttk.Label(header, text="Local resource observations • Live enforcement is not observed",
                                      style="HeaderMuted.TLabel", wraplength=700, justify="left")
        self.page_caption.pack(fill="x", pady=(4, 0))
        if self.wsl_clarity:
            self.page_caption.configure(text="This window: WSL · CPU, memory and storage: local Linux VM · enforcement unassessed")
        self.observation_context = ttk.Label(header, text="", style="HeaderMuted.TLabel", justify="left", wraplength=700)
        viewport = ttk.Frame(self.main)
        viewport.pack(fill="both", expand=True, pady=(16, 0))
        self.canvas = tk.Canvas(viewport, background=PALETTE["background"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(viewport, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(fill="both", expand=True)
        self.container = ttk.Frame(self.canvas)
        item = self.canvas.create_window(0, 0, anchor="nw", window=self.container)
        self.canvas.bind("<Configure>", lambda event: self.canvas.itemconfigure(item, width=event.width))
        self.container.bind("<Configure>", lambda event: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        root.bind("<Next>", lambda event: self.canvas.yview_scroll(1, "pages"))
        root.bind("<Prior>", lambda event: self.canvas.yview_scroll(-1, "pages"))
        self.pages = {name: ttk.Frame(self.container) for name in PAGES}
        self._overview()
        self._connections()
        self._governance()
        from .evidence_page import EvidencePage
        self.evidence_view = EvidencePage(self)
        self._activity()
        from .sextant_page import SextantPage
        self.sextant = SextantPage(self)
        self._system()
        self.show("Overview")
        if self.system_view.session is not None:
            self.system_view.session.restore()
        self.main.bind("<Configure>", self._resize, add="+")

    def _resize_sidebar_logo(self, event):
        size = 96 if event.height < 720 else 128
        if size != self.sidebar_logo_size and size in self.sidebar_logo_images:
            self.sidebar_logo.configure(image=self.sidebar_logo_images[size])
            self.sidebar_logo_size = size

    def _release_sidebar_logo(self, event):
        if event.widget is self.root:
            self.sidebar_logo_images.clear()  # Release Tcl images on their owning UI thread.

    def text(self, parent, value, style="TLabel"):
        label = ttk.Label(parent, text=value, style=style, wraplength=700, justify="left")
        label.pack(fill="x", anchor="w", pady=(0, 10))
        self.labels.append(label)
        return label

    def section(self, parent, heading, body):
        self.text(parent, heading, "Heading.TLabel")
        return self.text(parent, body)

    def show(self, name, focus=False):
        if name not in self.pages:
            raise ValueError("Unknown Control Center page")
        for page in self.pages.values():
            page.pack_forget()
        self.pages[name].pack(fill="both", expand=True)
        self.page_title.configure(text=name)
        for key, button in self.navigation.items():
            button.configure(style="Selected.Nav.TButton" if key == name else "Nav.TButton")
        self.current = name
        self.canvas.yview_moveto(0)
        if hasattr(self, "monitor"):
            self.monitor.set_active(name == "Overview")
        if hasattr(self, "evidence_view"):
            self.evidence_view.set_active(name == "Evidence")
        if hasattr(self, "system_view"):
            self.system_view.set_active(name == "System")
        if hasattr(self, "connections_view"):
            self.connections_view.set_active(name == "Connections")
        if hasattr(self, "activity_view"):
            self.activity_view.set_active(name == "Activity")
        if hasattr(self, "sextant"):
            self.sextant.set_active(name == "Sextant")
        if name == "Governance":
            self.decision_explorer.render()
        self.refresh_attention()
        if hasattr(self, "system_view") and self.system_view.readiness is not None:
            self.system_view.readiness.guide.update_banner()
        if focus:
            self.navigation[name].focus_set()

    def _overview(self):
        page = self.pages["Overview"]
        self.setup_guide_button = None
        from .setup_readiness import is_wsl
        if is_wsl():
            self.setup_guide_button = ttk.Button(page, text="Start guided setup", command=lambda: self.system_view.readiness.show_guide())
            self.setup_guide_button.pack(anchor="w", pady=(0, 10))
        from .resource_monitor import ResourceMonitor
        self.monitor = ResourceMonitor(page, self.root, self._resource_update)
        from .attention_panel import AttentionPanel
        self.needs_attention = AttentionPanel(self, page)
        heading = ttk.Frame(page)
        heading.pack(fill="x", pady=(0, 10))
        self.status_heading = heading
        heading.columnconfigure(0, weight=1)
        ttk.Label(heading, text="Operational status", style="Heading.TLabel").grid(row=0, column=0, sticky="w")
        self.attention = ttk.Label(heading, text="No enforcement assessment", style="Muted.TLabel")
        self.attention.grid(row=0, column=1, sticky="e")
        self.status_rows = {}
        for name, detail, target in (
            ("Connections", "Unknown. No live connection observer is configured. No reachability or connection count is inferred from resource readings.", "Connections"),
            ("Governance", "Unknown. This UI has no authoritative deployment enforcement evidence. A reachable service, normal CPU or a successful local comparison proves no enforcement.", "Governance"),
            ("Evidence", "Unknown. No canonical audit or deployment-report observer is configured. Activity contains local session messages; comparison results cover disposable fixtures only.", "Evidence"),
            ("Resource floor", "Unknown. No verify-latency observer is configured, so the resource floor is unmeasured on this box. Absence of a reading is never a pass.", "System"),
            ("System", "Unknown. Waiting for local resource observations. Resource thresholds are attention hints, not deployment health or authority verification.", "System"),
        ):
            row = StatusRow(page, name, detail, lambda target=target: self.show(target))
            self.status_rows[name] = row
        self.status_rows["Connections"].update("Unknown", "Unknown · No connection observer configured")
        self.status_rows["Governance"].update("Unknown", "Unknown · Enforcement not assessed")
        from .audit_frames import audit_frames_reading
        self.status_rows["Evidence"].update(*audit_frames_reading())
        from .resource_floor import ResourceFloor
        self.status_rows["Resource floor"].update(*ResourceFloor().reading())
        self.text(page, "Red: action required · amber: review · green: scoped checks passed · gray: unknown.\n"
                  "Discrete states, not a health score. Connected does not mean enforcement verified.", "Muted.TLabel")
        self.onboarding = ttk.Frame(page)
        self.onboarding.pack(fill="x", pady=(8, 0))
        self.text(self.onboarding, "First run: inspect System, compare disposable fixtures in Evidence, then review Activity. "
                  "Saving a performance setting is optional. Preview checks do not establish production readiness.", "Muted.TLabel")

    def _resource_update(self, sample):
        from .local_resources import level
        self.resource_observation = sample
        metrics = [sample.cpu, sample.memory, sample.storage]
        states = [level(metric.percent) for metric in metrics]
        issues = [name for name, state in zip(("CPU", "Memory", "Storage"), states) if state in ("Elevated", "Attention")]
        if "Attention" in states:
            state, summary = "Attention", "! Resource attention required: " + ", ".join(issues)
        elif "Elevated" in states:
            state, summary = "Elevated", "! Elevated resource usage: " + ", ".join(issues)
        elif "Unknown" in states:
            state, summary = "Unknown", "Unknown · Some resource readings are unavailable"
        else:
            state, summary = "Normal", "Recorded · Resource readings within thresholds"
        stamp = time.strftime("%H:%M:%S %Z", time.localtime(sample.observed_at))
        self.status_rows["System"].update(state, summary,
            f"Recorded from {sample.source} at {stamp}. Storage is volume {sample.volume}; capacity used is separate from disk I/O. "
            "Elevated begins at 75%; attention begins at 90%. These are resource hints only. "
            "No diagnostics, connection or deployment-enforcement pass is inferred.\n\n"
            + "\n".join(f"{name}: {metric.reason or f'{metric.percent:.1f}%'}" for name, metric in
                          zip(("CPU", "Memory", "Storage"), metrics)))
        self.attention.configure(text=(f"{len(issues)} resource item(s) need attention" if issues else
                                      "Resource readings incomplete · enforcement unknown" if "Unknown" in states else
                                      "No resource alerts · enforcement unknown"))
        self.refresh_attention()

    def refresh_attention(self):
        self.refresh_observation_context()
        if self.current != "Overview" or not all(hasattr(self, name) for name in
                ("needs_attention", "connections_view", "evidence_view", "governance_observation")):
            return
        from .attention_model import attention_items
        self.needs_attention.update(attention_items(
            connections=self.connections_view.observations, connection_errors=self.connections_view.errors,
            evidence=self.evidence_view.snapshot, evidence_error=bool(self.evidence_view.error),
            governance=self.governance_observation, governance_selected=self.governance_path is not None,
            resources=self.resource_observation))

    def _connections(self):
        from .connections_page import ConnectionsPage
        self.connections_view = ConnectionsPage(self)

    def _governance(self):
        page = self.pages["Governance"]
        from .governance_observer import GovernanceObservation
        self.governance_path = None
        self.governance_status = self.text(page, "", "Heading.TLabel")
        self.text(page, "Read-only observation • Connected does not mean governed. "
                  "This window cannot approve, grant, revoke or execute.", "Muted.TLabel")
        self.governance_tabs = ttk.Notebook(page)
        self.governance_tabs.pack(fill="both", expand=True)
        summary = ttk.Frame(self.governance_tabs, padding=(0, 10))
        self.decision_page = ttk.Frame(self.governance_tabs, padding=(0, 10))
        self.governance_tabs.add(summary, text="Summary")
        self.governance_tabs.add(self.decision_page, text="Decision Explorer")
        page = summary
        controls = ttk.Frame(page)
        controls.pack(fill="x", pady=(0, 12))
        ttk.Button(controls, text="Select snapshot…", command=self.select_governance_snapshot).pack(side="left")
        self.governance_refresh = ttk.Button(controls, text="Re-read", state="disabled",
                                             command=self.refresh_governance)
        self.governance_refresh.pack(side="left", padx=6)
        ttk.Button(controls, text="Clear", command=self.clear_governance).pack(side="left")
        self.governance_source = self.text(page, "", "Muted.TLabel")
        self.governance_fields = {}
        self.governance_rows = {}
        for name, title in (("policy", "Policy"), ("decisions", "Decisions"), ("integrity", "Audit integrity")):
            row = StatusRow(page, title, "", None)
            self.governance_rows[name] = row
            self.governance_fields[name] = row.detail
        self.text(page, "Expand a row for its evidence and limitations. Gray means Unknown; "
                  "red means a reported problem needs attention.", "Muted.TLabel")
        self.section(page, "Connect an observation source",
                     "Select a frozen read snapshot exported by your trusted Pulpo process "
                     "(pulpo.mcp-read-snapshot.v0 JSON). Do not select a state database, credential or raw audit file. "
                     "Selection stays in this session. On Ubuntu the export must be readable only by its owner.")
        self.section(page, "What needs further evidence",
                     "Deployment identity, current rules and grants, human authority, individual decisions, "
                     "permits, execution evidence and unresolved consequences remain Unknown. "
                     "Unknown consequences never authorize retry.")
        from .decision_explorer import DecisionExplorer
        self.decision_explorer = DecisionExplorer(self, self.decision_page)
        self._render_governance(GovernanceObservation())

    def select_governance_snapshot(self):
        from tkinter import filedialog
        selected = filedialog.askopenfilename(parent=self.root, title="Select frozen Pulpo read snapshot",
                                              filetypes=(("JSON snapshot", "*.json"),))
        if selected:
            self.reset_source_read("Governance")
            self.governance_path = Path(selected)
            self.governance_refresh.configure(state="normal")
            self.refresh_governance()

    def refresh_governance(self):
        from .governance_observer import observe_snapshot
        if self.governance_path is not None:
            observation = observe_snapshot(self.governance_path)
            self.record_source_read("Governance", observation.policy.startswith("Recorded"))
            self._render_governance(observation)

    def clear_governance(self):
        from .governance_observer import GovernanceObservation
        self.governance_path = None
        self.reset_source_read("Governance")
        self.governance_refresh.configure(state="disabled")
        self._render_governance(GovernanceObservation())

    def _render_governance(self, observation):
        self.governance_observation = observation
        self.governance_status.configure(text=observation.summary,
                                         foreground=PALETTE["error"] if observation.state == "Attention" else PALETTE["muted"])
        location = f"Selected file: {self.governance_path}\n" if self.governance_path else ""
        self.governance_source.configure(text=location + observation.source)
        summaries = {"policy": "Unknown · No policy observation", "decisions": "Unknown · Decision records unavailable",
                     "integrity": "Unknown · No audit observation"}
        if observation.policy.startswith("Recorded"):
            summaries["policy"] = "Recorded · Source-reported fingerprint"
            summaries["integrity"] = ("Attention · Source reports audit check FAILED" if observation.state == "Attention"
                                       else "Recorded · Source reports audit check passed")
        for name, row in self.governance_rows.items():
            state = "Attention" if name == "integrity" and observation.state == "Attention" else "Unknown"
            row.update(state, summaries[name], getattr(observation, name))
        self.status_rows["Governance"].update(observation.state, observation.summary,
                                               "Enforcement remains unassessed. " + observation.source)
        self.refresh_attention()

    def _activity(self):
        from .activity_page import ActivityPage
        self.activity_view = ActivityPage(self)
        self.output = self.activity_view.output

    def append(self, message):
        """Preserve the legacy local-message entry point."""
        self.record_activity(message)

    def record_activity(self, message, **metadata):
        return self.activity_view.add(message, **metadata)

    def _system(self):
        from .system_page import SystemPage
        self.system_view = SystemPage(self)

    def record_source_read(self, key, succeeded):
        from .source_health_model import SOURCE_KEYS, SourceRead
        if key not in SOURCE_KEYS or type(succeeded) is not bool:
            raise ValueError("unsupported_source_read")
        self.source_reads[key] = SourceRead(time.time_ns(), succeeded)
        if succeeded:
            from .observation_clarity import source_paths
            path = source_paths(self).get(key)
            self.source_success_reads[key] = (str(path), self.source_reads[key].recorded_at_ns)

    def reset_source_read(self, key):
        self.source_reads.pop(key, None)
        self.source_success_reads.pop(key, None)
        self.source_test_labels.pop(key, None)
        self.source_machine_labels.pop(key, None)

    def source_description(self, key):
        from .observation_clarity import source_paths
        path = source_paths(self).get(key)
        label = self.source_machine_labels.get(key)
        if path is not None and label is not None and label[0] == str(path):
            return label[1] + " (operator description; unverified)"
        return "Unknown · exporter machine not supplied"

    def source_read_age(self, key, now_ns=None):
        from .observation_clarity import source_paths, elapsed_age
        path = source_paths(self).get(key)
        value = self.source_success_reads.get(key)
        if path is None or value is None or value[0] != str(path):
            return "Unknown · no successful local read"
        return elapsed_age(value[1], now_ns)

    def refresh_observation_context(self):
        if not self.wsl_clarity:
            return
        from .observation_clarity import context_text, source_paths
        text = context_text(source_paths(self), self.source_test_labels, compact=self.compact_source_context)
        self.observation_context.configure(text=text)
        if text:
            self.observation_context.pack(fill="x", pady=(6, 0))
        else:
            self.observation_context.pack_forget()

    def source_last_success(self, key):
        from .observation_clarity import source_paths
        from .decision_explorer import record_time
        value = self.source_success_reads.get(key)
        if value and str(source_paths(self).get(key)) == value[0]:
            return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(value[1] / 1e9)) + " · local read, not source freshness"
        return "Unknown · no successful read recorded for this selection"

    def refresh_profile(self):
        classification, explanation = profile_observation(self.profile)
        self.profile_label.configure(text=f"{classification} • {explanation}")

    def _resize(self, event):
        if event.widget is not self.main:
            return
        width = max(260, event.width - 72)
        self.compact_source_context = width < 650
        self.refresh_observation_context()
        if self.wsl_clarity:
            self.page_caption.configure(text="WSL window · local VM resources · enforcement unassessed" if width < 650 else
                "This window: WSL · CPU, memory and storage: local Linux VM · enforcement unassessed")
        self.page_caption.configure(wraplength=max(220, event.width - 96))
        self.observation_context.configure(wraplength=max(220, event.width - 96))
        for label in self.labels:
            label.configure(wraplength=width)
        if width < 650:
            self.attention.grid(row=1, column=0, columnspan=2, sticky="w", pady=(4, 0))
        else:
            self.attention.grid(row=0, column=1, columnspan=1, sticky="e", pady=0)
