import flet as ft
import os
import time
from engine import SecurityEngine
from pathlib import Path

# --- GLOBAL PALETTE ---
BG_DARK = "#091413"
SECONDARY = "#285A48"
PRIMARY = "#408A71"
ACCENT = "#B0E4CC"
TEXT_DIM = "#9E9E9E"

class AARApp:
    def __init__(self, page: ft.Page):
        self.page = page
        self.engine = SecurityEngine(work_dir="aar_work")
        self.extraction_data = None
        self.readable_classes = []
        self.skip_animation = False
        self.fast_forward_enabled = False
        self.original_aar_name = "analysis"
        self.current_file_rel = None 
        self.file_states = {} # {rel: {"full": str, "typed": str, "mode": str}}
        self._init_components()
        self.setup_ui()
        self._init_toast()

    def _init_toast(self):
        self.toast_text = ft.Text("", color=ft.Colors.BLACK, weight="bold")
        self.toast_action_btn = ft.TextButton("VIEW", on_click=None, style=ft.ButtonStyle(color=PRIMARY))
        
        self.toast_container = ft.Container(
            content=ft.Row([
                ft.Icon("info_outline", color=PRIMARY),
                self.toast_text,
                self.toast_action_btn
            ], spacing=10),
            padding=ft.padding.symmetric(horizontal=20, vertical=10),
            bgcolor=ACCENT,
            border_radius=10,
            shadow=ft.BoxShadow(blur_radius=15, color="black,0.3"),
            top=-100, # Hidden initially
            left=300,
            right=300,
            animate_position=ft.animation.Animation(400, "decelerate"),
        )
        self.page.overlay.append(self.toast_container)

    def show_toast(self, message, action_label=None, action_callback=None):
        self.toast_text.value = message
        if action_label:
            self.toast_action_btn.text = action_label
            self.toast_action_btn.on_click = action_callback
            self.toast_action_btn.visible = True
        else:
            self.toast_action_btn.visible = False
            
        self.toast_container.top = 20
        self.page.update()
        
        # Auto-hide after 4s
        def hide():
            time.sleep(4)
            self.toast_container.top = -100
            self.page.update()
        
        import threading
        threading.Thread(target=hide, daemon=True).start()

    def _init_components(self):
        # Persistent UI Components for Explorer
        self.code_view = ft.TextField(
            multiline=True,
            read_only=True,
            expand=True,
            text_style=ft.TextStyle(size=13),
            bgcolor=ft.Colors.BLACK,
            border=ft.border.all(1, PRIMARY + ",0.2"),
            border_radius=10,
        )
        self.rating_text = ft.Text("Obfuscation Strength: -", weight=ft.FontWeight.BOLD)
        self.progress_bar = ft.ProgressBar(width=400, color=ACCENT, visible=False)
        self.summary_stats = ft.Text("", size=12)
        self.summary_insights = ft.Text("", size=11, color=TEXT_DIM)
        
        self.analysis_summary_card = ft.Container(
            visible=False,
            padding=20,
            bgcolor=PRIMARY + ",0.05",
            border=ft.border.all(1, ACCENT + ",0.2"),
            border_radius=15,
            content=ft.Column([
                ft.Row([
                    ft.Icon("insights_rounded", color=ACCENT),
                    ft.Text("Smart Analysis Summary", weight="bold", size=16),
                ]),
                ft.Divider(height=10, color="transparent"),
                ft.Row([
                    ft.Column([
                        ft.Text("STRUCTURE", size=10, weight="bold", color=ACCENT),
                        self.summary_stats,
                    ], expand=1),
                    ft.VerticalDivider(),
                    ft.Column([
                        ft.Text("EXTRACTION INSIGHTS", size=10, weight="bold", color=ft.Colors.ORANGE_ACCENT),
                        self.summary_insights,
                    ], expand=2),
                ], height=80),
            ])
        )
        
        # Animation Control Buttons
        self.skip_btn = ft.IconButton(
            icon="skip_next_rounded", 
            tooltip="Skip Animation", 
            visible=False,
            on_click=lambda _: self.request_skip()
        )
        self.ff_btn = ft.IconButton(
            icon="fast_forward_rounded", 
            tooltip="Fast Forward", 
            visible=False,
            on_click=lambda _: self.request_ff()
        )

    def setup_ui(self):
        self.page.title = "AAR Security Analyzer PRO"
        self.page.theme_mode = ft.ThemeMode.DARK
        self.page.window.width = 1300
        self.page.window.height = 900
        self.page.theme = ft.Theme(
            use_material3=True,
            color_scheme=ft.ColorScheme(
                primary=PRIMARY,
                secondary=SECONDARY,
                surface=BG_DARK,
                on_surface=ft.Colors.WHITE,
                outline=PRIMARY,
            )
        )

        # UI Components
        self.nav_rail = ft.NavigationRail(
            label_type=ft.NavigationRailLabelType.ALL,
            min_width=100,
            min_extended_width=200,
            bgcolor=BG_DARK,
            indicator_color=ACCENT,
            selected_index=0,
            indicator_shape=ft.RoundedRectangleBorder(radius=10),
            destinations=[
                ft.NavigationRailDestination(
                    icon="dashboard_customize_outlined", 
                    selected_icon="dashboard_customize", 
                    label="Home"
                ),
                ft.NavigationRailDestination(
                    icon="analytics_outlined", 
                    selected_icon="analytics", 
                    label="Analysis"
                ),
                ft.NavigationRailDestination(
                    icon="folder_copy_outlined", 
                    selected_icon="folder_copy", 
                    label="Explorer"
                ),
                ft.NavigationRailDestination(
                    icon="security_outlined", 
                    selected_icon="security", 
                    label="Vulnerabilities"
                ),
            ],
            on_change=self.handle_nav_change,
        )

        self.content_area = ft.Container(
            expand=True,
            padding=40,
            gradient=ft.LinearGradient(
                begin=ft.alignment.top_left,
                end=ft.alignment.bottom_right,
                colors=[BG_DARK, ft.Colors.BLACK],
            ),
            content=self.get_home_view()
        )

        self.page.add(
            ft.Row(
                [
                    self.nav_rail,
                    self.content_area,
                ],
                expand=True,
            )
        )

    def handle_nav_change(self, e):
        idx = e.control.selected_index
        if idx == 0:
            self.content_area.content = self.get_home_view()
        elif idx == 1:
            self.content_area.content = self.get_analysis_view()
        elif idx == 2:
            self.content_area.content = self.get_explorer_view()
        elif idx == 3:
            self.content_area.content = self.get_vulnerabilities_view()
        self.page.update()

    # --- VIEWS ---

    def get_home_view(self):
        return ft.Column(
            [
                ft.Icon("lock_person_rounded", size=80, color=ft.Colors.CYAN_ACCENT),
                ft.Text("AAR Security Analyzer", style=ft.TextThemeStyle.HEADLINE_LARGE, weight=ft.FontWeight.BOLD),
                ft.Text("Next-Gen Reverse Engineering & Obfuscation Analysis", style=ft.TextThemeStyle.BODY_LARGE, color=ft.Colors.CYAN_ACCENT_700),
                ft.Divider(height=60, color=ft.Colors.TRANSPARENT),
                
                ft.Container(
                    content=ft.Column([
                        ft.Icon("cloud_upload_outlined", size=60, color=ACCENT),
                        ft.Text("Drag and Drop AAR File", size=18, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                        ft.Text("Or click the button below", size=14, color=TEXT_DIM),
                        ft.Divider(height=20, color=ft.Colors.TRANSPARENT),
                        ft.FilledButton(
                            "Select AAR File", 
                            icon="search_rounded",
                            style=ft.ButtonStyle(
                                color=ft.Colors.BLACK,
                                bgcolor=ACCENT,
                                padding=25,
                                shape=ft.RoundedRectangleBorder(radius=15),
                            ),
                            on_click=lambda _: self.file_picker.pick_files()
                        ),
                    ], horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                    bgcolor=SECONDARY + ",0.2",
                    border=ft.border.all(1, ACCENT + ",0.2"),
                    border_radius=30,
                    padding=60,
                    alignment=ft.alignment.center,
                    width=500,
                )
            ],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            alignment=ft.MainAxisAlignment.CENTER,
            expand=True
        )

    def get_analysis_view(self):
        if not self.extraction_data:
            return self.get_empty_state()
        
        class_files = self.engine.list_class_files(self.extraction_data["jar_extracted"])
        obf = self.engine.check_obfuscation(class_files)
        self.readable_classes = obf["readable"]

        return ft.Column([
            ft.Text("Security Overview", style=ft.TextThemeStyle.HEADLINE_MEDIUM, weight=ft.FontWeight.BOLD),
            ft.Divider(height=20, color=ft.Colors.TRANSPARENT),
            ft.Row([
                self.stat_card("Obfuscation", f"{obf['score']}%", "shield", ACCENT),
                self.stat_card("Classes", str(len(class_files)), "class", PRIMARY),
                self.stat_card("Readable", str(len(self.readable_classes)), "visibility", ft.Colors.ORANGE_ACCENT),
            ], spacing=20),
            ft.Divider(height=40, color=ft.Colors.TRANSPARENT),
            ft.Text("Quick Insights", style=ft.TextThemeStyle.TITLE_LARGE, color=ACCENT),
            ft.Container(
                expand=True,
                content=ft.ListView(
                    controls=[
                        ft.ListTile(
                            leading=ft.Icon("warning" if obf['score']<50 else "check_circle", color=ft.Colors.ORANGE if obf['score']<50 else ACCENT),
                            title=ft.Text("Analysis Result", color=ft.Colors.WHITE),
                            subtitle=ft.Text("Your SDK has partial obfuscation. Some internal classes are still readable." if obf['score']<70 else "Obfuscation coverage is looking good.", color=TEXT_DIM)
                        )
                    ]
                )
            ),
            ft.Divider(height=40, color=ft.Colors.TRANSPARENT),
            ft.Text("⬇️ Export to outputs/", style=ft.TextThemeStyle.TITLE_LARGE, color=ACCENT),
            ft.Text("Automated extraction of analysis artifacts and source components.", size=12, color=TEXT_DIM),
            ft.Divider(height=10, color="transparent"),
            ft.Row([
                ft.FilledButton(
                    "Export .aar as .zip", 
                    icon="archive_outlined",
                    style=ft.ButtonStyle(bgcolor=PRIMARY, color=ft.Colors.WHITE),
                    on_click=lambda _: self.trigger_export("aar_as_zip")
                ),
                ft.FilledButton(
                    "Export AAR Contents", 
                    icon="folder_zip_outlined",
                    style=ft.ButtonStyle(bgcolor=PRIMARY, color=ft.Colors.WHITE),
                    on_click=lambda _: self.trigger_export("aar_contents")
                ),
            ], spacing=20),
            ft.Row([
                ft.FilledButton(
                    "Export classes.jar Contents", 
                    icon="integration_instructions_outlined",
                    style=ft.ButtonStyle(bgcolor=SECONDARY, color=ft.Colors.WHITE),
                    on_click=lambda _: self.trigger_export("jar_contents")
                ),
                ft.FilledButton(
                    "Export Security Report (JSON)", 
                    icon="description_outlined",
                    style=ft.ButtonStyle(bgcolor=ACCENT, color=ft.Colors.BLACK),
                    on_click=lambda _: self.trigger_export("report_json")
                ),
            ], spacing=20),
        ], expand=True, scroll=ft.ScrollMode.AUTO)

    def get_explorer_view(self):
        if not self.extraction_data:
            return self.get_empty_state()

        # Get all detectable files
        all_files = self.engine.list_all_explorer_files(self.extraction_data)

        # File List with Categories/Icons
        file_items = []
        for f in all_files:
            is_selected = self.current_file_rel == f["rel"]
            icon = "description_outlined"
            icon_color = PRIMARY
            if f["type"] == "xml":
                icon = "code_rounded"
                icon_color = ft.Colors.ORANGE_ACCENT
            elif f["type"] == "class":
                icon = "integration_instructions_outlined"
            elif f["type"] in ["java", "kt"]:
                icon = "terminal_rounded"
                icon_color = ACCENT

            file_items.append(
                ft.Container(
                    content=ft.Row([
                        # Selection Indicator
                        ft.Container(
                            width=4,
                            height=30,
                            bgcolor=ACCENT if is_selected else ft.Colors.TRANSPARENT,
                            border_radius=2
                        ),
                        ft.ListTile(
                            title=ft.Text(f["name"], size=13, weight=ft.FontWeight.W_600 if is_selected else ft.FontWeight.W_400, color=ft.Colors.WHITE if is_selected else TEXT_DIM),
                            subtitle=ft.Text(f["rel"], size=10, color=TEXT_DIM if not is_selected else ft.Colors.WHITE70),
                            leading=ft.Icon(icon, size=22, color=ACCENT if is_selected else icon_color),
                            on_click=lambda e, file_obj=f: self.load_file(file_obj),
                            mouse_cursor=ft.MouseCursor.CLICK,
                            expand=True,
                        ),
                    ], spacing=10),
                    bgcolor=SECONDARY if is_selected else ft.Colors.TRANSPARENT,
                    on_hover=lambda e: self.on_item_hover(e),
                    border_radius=12,
                    padding=ft.padding.only(left=5),
                    animate=ft.animation.Animation(300, "decelerate"),
                )
            )

        return ft.Row([
            # Left Sidebar for Classes
            ft.Container(
                width=350,
                padding=10,
                bgcolor="white,0.05",
                border_radius=20,
                content=ft.Column([
                    ft.Text(f"AAR Explorer ({len(all_files)})", weight=ft.FontWeight.BOLD, color=ft.Colors.CYAN_ACCENT),
                    ft.Divider(height=10),
                    ft.ListView(
                        expand=True,
                        controls=file_items
                    )
                ])
            ),
            # Right Code Area
            ft.Column([
                ft.Row([
                    ft.Text("File Viewer", weight=ft.FontWeight.BOLD, size=20, expand=True),
                    ft.IconButton(
                        icon="content_copy", 
                        tooltip="Copy to Clipboard",
                        icon_color=ACCENT,
                        on_click=lambda _: self.copy_to_clipboard()
                    ),
                    ft.IconButton(
                        icon="raw_on_rounded",
                        tooltip="View Raw Bytecode",
                        icon_color=PRIMARY,
                        on_click=lambda _: self.show_raw_class()
                    ),
                    self.ff_btn,
                    self.skip_btn,
                    ft.FilledButton(
                        "Decompile Java", 
                        icon="java", 
                        style=ft.ButtonStyle(color=ft.Colors.WHITE, bgcolor=PRIMARY),
                        on_click=lambda _: self.run_decompile("java")
                    ),
                    ft.FilledButton(
                        "AI Refactor (Kotlin)", 
                        icon="auto_awesome_rounded", 
                        style=ft.ButtonStyle(color=ft.Colors.BLACK, bgcolor=ACCENT),
                        on_click=lambda _: self.run_decompile("kt")
                    ),
                ], spacing=10),
                self.progress_bar,
                self.code_view,
                self.analysis_summary_card,
                ft.Container(
                    padding=10,
                    content=self.rating_text
                )
            ], expand=True, spacing=15)
        ], expand=True, spacing=20)

    def get_vulnerabilities_view(self):
        if not self.extraction_data:
            return self.get_empty_state()
        
        class_files = self.engine.list_class_files(self.extraction_data["jar_extracted"])
        vulns = self.engine.scan_for_vulnerabilities(class_files)
        
        return ft.Column([
            ft.Text("Vulnerability Scan", style=ft.TextThemeStyle.HEADLINE_MEDIUM, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
            ft.Text(f"Detected {len(vulns)} pattern matches in class paths.", color=TEXT_DIM),
            ft.Divider(height=20, color=SECONDARY),
            ft.Container(
                expand=True,
                content=ft.ListView(
                    controls=[
                        ft.Card(
                            elevation=0,
                            color=SECONDARY + ",0.1",
                            content=ft.Container(
                                padding=15,
                                content=ft.ListTile(
                                    leading=ft.Text(v["severity"].split()[0], size=20),
                                    title=ft.Text(v["pattern"], weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                                    subtitle=ft.Text(v["file"], color=TEXT_DIM),
                                    trailing=ft.Text(v["severity"].split()[1], color=ACCENT)
                                )
                            )
                        ) for v in vulns
                    ]
                )
            )
        ], expand=True)

    def get_empty_state(self):
        return ft.Column([
            ft.Icon("file_open_outlined", size=60, color="surfacevariant"),
            ft.Text("No AAR file loaded", style=ft.TextThemeStyle.TITLE_LARGE, color="surfacevariant"),
            ft.Text("Upload a file from the Home screen to begin analysis.", color="surfacevariant")
        ], alignment=ft.MainAxisAlignment.CENTER, horizontal_alignment=ft.CrossAxisAlignment.CENTER, expand=True)

    def stat_card(self, title, value, icon, color):
        return ft.Container(
            content=ft.Row([
                ft.Icon(icon, size=30, color=color),
                ft.Column([
                    ft.Text(title, size=12, color="onsurfacevariant"),
                    ft.Text(value, size=24, weight=ft.FontWeight.BOLD),
                ], spacing=0)
            ], spacing=15),
            padding=25,
            bgcolor=SECONDARY + ",0.1",
            border=ft.border.all(1, PRIMARY + ",0.2"),
            border_radius=20,
            width=280
        )

    # --- HANDLERS ---

    def show_raw_class(self):
        if not hasattr(self, 'current_file') or self.current_file["type"] != "class":
            return
            
        # Mock raw display: headers + size + snippet
        raw_text = f"// RAW CLASS FILE: {self.current_file['rel']}\n"
        raw_text += "// Bytes: CAFEBABE ... \n"
        raw_text += "// Direct view of JVM Bytecode headers.\n"
        raw_text += "\n[HEADER]\nMagic: 0xCAFEBABE\nVersion: 52.0 (Java 8)\n"
        
        # Save state as 'raw'
        self.file_states[self.current_file_rel] = {
            "full": raw_text,
            "typed": raw_text,
            "mode": "raw"
        }
        self.code_view.value = raw_text
        self.page.update()

    def load_file(self, file_obj):
        self.current_file = file_obj
        self.current_file_rel = file_obj["rel"]
        
        # Refresh Explorer UI
        self.content_area.content = self.get_explorer_view()
        
        # Restore or Init State
        if self.current_file_rel in self.file_states:
            state = self.file_states[self.current_file_rel]
            self.code_view.value = state["typed"]
            self.page.update()
        else:
            self.code_view.value = f"// File: {file_obj['rel']}\n// Preview Mode: {file_obj['type'].upper()}"
            self.analysis_summary_card.visible = False
            
            if file_obj["type"] == "class":
                self.show_raw_class()
            else:
                content = self.engine.read_source_file(file_obj["path"])
                self.animate_text_loading(content, self.current_file_rel)

        self.page.update()

    def copy_to_clipboard(self):
        if self.code_view.value:
            self.page.set_clipboard(self.code_view.value)
            self.show_toast("Copied to clipboard!")

    def request_skip(self):
        self.skip_animation = True

    def request_ff(self):
        self.fast_forward_enabled = True
        self.ff_btn.icon_color = ACCENT
        self.page.update()

    def animate_text_loading(self, total_content, target_rel):
        """Precision Typewriter Animation with interruption and state persistence."""
        self.skip_animation = False
        self.fast_forward_enabled = False
        self.skip_btn.visible = True
        self.ff_btn.visible = True
        self.ff_btn.icon_color = None
        self.page.update()

        # Init state if not exists
        if target_rel not in self.file_states:
            self.file_states[target_rel] = {"full": total_content, "typed": "", "mode": "source"}

        words = total_content.split(" ")
        self.code_view.value = ""
        
        batch_size = 5 
        base_delay = 0.25 
        
        for i in range(0, len(words), batch_size):
            # INTERRUPT: If current selected file changed, stop animating this one
            if self.current_file_rel != target_rel:
                break

            if self.skip_animation:
                self.code_view.value = total_content
                self.file_states[target_rel]["typed"] = total_content
                break

            chunk = " ".join(words[i : i + batch_size])
            if i > 0: self.code_view.value += " "
            self.code_view.value += chunk
            
            # Save partial state
            self.file_states[target_rel]["typed"] = self.code_view.value
            
            self.page.update()
            
            current_delay = base_delay / 10 if self.fast_forward_enabled else base_delay
            time.sleep(current_delay)

        self.skip_btn.visible = False
        self.ff_btn.visible = False
        self.page.update()

    def run_decompile(self, mode):
        if not hasattr(self, 'current_file') or self.current_file["type"] != "class":
            self.show_toast("Select a .class file for decompilation.")
            return

        self.progress_bar.visible = True
        self.code_view.value = f"// Running {mode.upper()} Decompiler (Vineflower/CFR)..."
        self.page.update()
        
        res = self.engine.decompile(self.current_file["rel"], self.extraction_data["jar_extracted"], mode=mode)
        self.progress_bar.visible = False
        
        if res["success"]:
            total_content = res["content"]
            if mode == "kt":
                total_content = "// [AI Refactor: Enabled]\n" + total_content
            
            self.animate_text_loading(total_content, self.current_file_rel)
            
            # Rating & Summary...
            rt = res["rating"]
            self.rating_text.value = f"Obfuscation Strength: {rt['score']}/100 - {rt['verdict']}"
            self.rating_text.color = ACCENT if rt['score'] > 70 else ft.Colors.ORANGE_ACCENT
            
            ana = res["analysis"]
            self.summary_stats.value = f"• Variables: {ana['counts']['fields']}\n• Functions: {ana['counts']['methods']}"
            self.summary_stats.color = ft.Colors.WHITE
            self.summary_insights.value = "\n".join([f"→ {ins}" for ins in ana["insights"]])
            self.summary_insights.color = TEXT_DIM
            self.analysis_summary_card.visible = True
        else:
            self.code_view.value = f"// Error: {res['error']}"
        self.page.update()

    def on_item_hover(self, e):
        e.control.bgcolor = "white,0.1" if e.data == "true" else None
        e.control.update()

    def on_file_result(self, e):
        if e.files:
            file_path = e.files[0].path
            self.original_aar_name = Path(file_path).stem
            self.extraction_data = self.engine.extract_aar(file_path)
            # Switch to Analysis tab
            self.nav_rail.selected_index = 1
            self.handle_nav_change(e=ft.ControlEvent(target="", name="", data="", control=self.nav_rail, page=self.page))

    def trigger_export(self, mode):
        if not self.extraction_data: return
        
        # Ensure outputs/ directory
        out_dir = "outputs"
        if not os.path.exists(out_dir):
            os.makedirs(out_dir)
            
        tag = "extracted"
        ext = "zip"
        
        if mode == "aar_as_zip": tag = "original"
        elif mode == "jar_contents": tag = "classes"
        elif mode == "report_json": 
            tag = "report"
            ext = "json"
            
        file_name = f"{self.original_aar_name}-{tag}.{ext}"
        target_path = os.path.join(out_dir, file_name)
        
        try:
            if mode == "report_json":
                class_files = self.engine.list_class_files(self.extraction_data["jar_extracted"])
                obf = self.engine.check_obfuscation(class_files)
                vulns = self.engine.scan_for_vulnerabilities(class_files)
                report = {
                    "analyzed_file": self.original_aar_name,
                    "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "obfuscation_score": obf["score"],
                    "total_classes": len(class_files),
                    "vulnerabilities": vulns
                }
                import json
                with open(target_path, "w") as f:
                    json.dump(report, f, indent=4)
            
            elif mode in ["aar_contents", "aar_as_zip"]:
                self.engine.make_zip_from_dir(self.extraction_data["aar_zip"], target_path)
            
            elif mode == "jar_contents":
                self.engine.make_zip_from_dir(self.extraction_data["jar_extracted"], target_path)

            self.show_toast(
                f"Exported to: {file_name}", 
                action_label="VIEW", 
                action_callback=lambda _: os.startfile(os.path.abspath("outputs"))
            )
            
        except Exception as ex:
            self.show_toast(f"Export failed: {str(ex)}")

# Global File Picker
def main(page: ft.Page):
    app = AARApp(page)
    file_picker = ft.FilePicker(on_result=app.on_file_result)
    app.file_picker = file_picker
    page.overlay.append(file_picker)
    page.update()

if __name__ == "__main__":
    ft.app(target=main)
