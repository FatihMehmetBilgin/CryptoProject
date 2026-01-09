from __future__ import annotations

import tkinter as tk
from tkinter import ttk, messagebox

import customtkinter as ctk

from backend.auth import register_user, login_user, AuthSession
from backend.keystore import KeyStore
from backend.service import SecureMailService, ReadResult
from database.db import Database


class SecureMailTkApp:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.db.init_schema()

        self.keystore = KeyStore()
        self.service = SecureMailService(db=self.db)

        self.session: AuthSession | None = None

        # ---- CustomTkinter global theme ----
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        # ---- Root window ----
        self.root = ctk.CTk()
        self.root.title("SecureMail (COMP417)")
        self.root.geometry("980x620")
        self.root.minsize(980, 620)

        # ✅ ttk (Treeview) dark style: must be called after root creation
        self._init_ttk_dark_style()

        self.root.grid_columnconfigure(0, weight=1)
        self.root.grid_rowconfigure(0, weight=1)

        # Frames
        self.frame_login = ctk.CTkFrame(self.root, corner_radius=16)
        self.frame_main = ctk.CTkFrame(self.root, corner_radius=16)

        self.frame_login.grid(row=0, column=0, padx=18, pady=18, sticky="nsew")

        # UI handles
        self.ent_user: ctk.CTkEntry | None = None
        self.ent_pass: ctk.CTkEntry | None = None
        self.lbl_strength: ctk.CTkLabel | None = None

        self.lbl_current_user: ctk.CTkLabel | None = None
        self.tabview: ctk.CTkTabview | None = None

        # Inbox widgets
        self.tree_inbox: ttk.Treeview | None = None

        # Compose widgets
        self.cmb_recipient: ctk.CTkComboBox | None = None
        self.txt_body: ctk.CTkTextbox | None = None

        # Build UIs
        self._build_login_ui()
        self._build_main_ui()

        # Keyboard shortcuts
        self.root.bind("<Return>", lambda _e: self._on_enter_pressed())

    def run(self) -> None:
        self.root.mainloop()

    # -------------------- ttk DARK STYLE --------------------
    def _init_ttk_dark_style(self) -> None:
        style = ttk.Style(self.root)

        # Windows might ignore default theme colors; force 'clam'
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        bg = "#111827"          # Outer frame tone
        panel = "#0b1220"       # Tree background
        fg = "#e5e7eb"          # Text color
        header_bg = "#1f2937"   # Header background
        header_fg = "#f9fafb"
        sel_bg = "#2563eb"      # Selected row background
        sel_fg = "#ffffff"

        style.configure(
            "SecureMail.Treeview",
            background=panel,
            fieldbackground=panel,
            foreground=fg,
            bordercolor=bg,
            lightcolor=bg,
            darkcolor=bg,
            rowheight=28,
        )

        style.configure(
            "SecureMail.Treeview.Heading",
            background=header_bg,
            foreground=header_fg,
            relief="flat",
        )

        style.map(
            "SecureMail.Treeview",
            background=[("selected", sel_bg)],
            foreground=[("selected", sel_fg)],
        )

        style.map(
            "SecureMail.Treeview.Heading",
            background=[("active", header_bg)],
            foreground=[("active", header_fg)],
        )

        # (Optional) style the scrollbar to match
        style.configure(
            "SecureMail.Vertical.TScrollbar",
            background=header_bg,
            troughcolor=panel,
            bordercolor=bg,
            lightcolor=bg,
            darkcolor=bg,
            arrowcolor=fg,
        )

    # -------------------- UI BUILD --------------------
    def _build_login_ui(self) -> None:
        f = self.frame_login
        f.grid_columnconfigure(0, weight=1)

        title = ctk.CTkLabel(
            f, text="Secure Login", font=ctk.CTkFont(size=28, weight="bold")
        )
        title.grid(row=0, column=0, pady=(34, 14))

        self.ent_user = ctk.CTkEntry(f, width=340, height=42, placeholder_text="Username")
        self.ent_user.grid(row=1, column=0, pady=10)

        self.ent_pass = ctk.CTkEntry(f, width=340, height=42, placeholder_text="Password", show="*")
        self.ent_pass.grid(row=2, column=0, pady=(10, 2))
        self.ent_pass.bind("<KeyRelease>", self._check_password_strength)

        self.lbl_strength = ctk.CTkLabel(f, text="", font=ctk.CTkFont(size=12))
        self.lbl_strength.grid(row=3, column=0, pady=(0, 12))

        btn_login = ctk.CTkButton(f, text="Login", width=340, height=44, command=self._login)
        btn_login.grid(row=4, column=0, pady=(8, 10))

        btn_register = ctk.CTkButton(
            f,
            text="Register",
            width=340,
            height=44,
            fg_color="transparent",
            border_width=2,
            command=self._register,
        )
        btn_register.grid(row=5, column=0, pady=(0, 6))

        hint = ctk.CTkLabel(
            f,
            text="Note: Private key is stored encrypted in the DB (optional: keys/ fallback).",
            text_color="#9aa4b2",
            font=ctk.CTkFont(size=12),
        )

        hint.grid(row=6, column=0, pady=(10, 0))

    def _build_main_ui(self) -> None:
        f = self.frame_main
        f.grid_columnconfigure(0, weight=1)
        f.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(f, corner_radius=12)
        top.grid(row=0, column=0, padx=14, pady=(14, 8), sticky="ew")
        top.grid_columnconfigure(1, weight=1)

        self.lbl_current_user = ctk.CTkLabel(
            top, text="User: -", font=ctk.CTkFont(size=14, weight="bold")
        )
        self.lbl_current_user.grid(row=0, column=0, padx=12, pady=10, sticky="w")

        btn_logout = ctk.CTkButton(top, text="Logout", fg_color="#ff3b30", width=110, command=self._logout)
        btn_logout.grid(row=0, column=2, padx=12, pady=10, sticky="e")

        self.tabview = ctk.CTkTabview(f)
        self.tabview.grid(row=1, column=0, padx=14, pady=(0, 14), sticky="nsew")

        self.tabview.add("Inbox")
        self.tabview.add("New Message")

        self._build_inbox_tab(self.tabview.tab("Inbox"))
        self._build_compose_tab(self.tabview.tab("New Message"))

    def _build_inbox_tab(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        controls = ctk.CTkFrame(tab, corner_radius=12)
        controls.grid(row=0, column=0, padx=12, pady=12, sticky="ew")
        controls.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(controls, text="Inbox", font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, padx=12, pady=10, sticky="w"
        )

        btn_refresh = ctk.CTkButton(controls, text="Refresh", width=110, command=self._refresh_inbox)
        btn_refresh.grid(row=0, column=1, padx=8, pady=10)

        btn_read = ctk.CTkButton(controls, text="Read Selected", width=160, command=self._read_selected_message)
        btn_read.grid(row=0, column=2, padx=8, pady=10)

        table_frame = ctk.CTkFrame(tab, corner_radius=12)
        table_frame.grid(row=1, column=0, padx=12, pady=(0, 12), sticky="nsew")
        table_frame.grid_columnconfigure(0, weight=1)
        table_frame.grid_rowconfigure(0, weight=1)

        columns = ("id", "sender", "created_at")
        tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            height=18,
            style="SecureMail.Treeview",  # ✅ dark style
        )
        tree.heading("id", text="ID")
        tree.heading("sender", text="Sender")
        tree.heading("created_at", text="Date")

        tree.column("id", width=80, anchor="center")
        tree.column("sender", width=220, anchor="w")
        tree.column("created_at", width=520, anchor="w")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=tree.yview, style="SecureMail.Vertical.TScrollbar")
        tree.configure(yscrollcommand=vsb.set)

        tree.grid(row=0, column=0, sticky="nsew", padx=(12, 0), pady=12)
        vsb.grid(row=0, column=1, sticky="ns", padx=(0, 12), pady=12)

        tree.bind("<Double-1>", lambda _e: self._read_selected_message())

        self.tree_inbox = tree

    def _build_compose_tab(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        header = ctk.CTkFrame(tab, corner_radius=12)
        header.grid(row=0, column=0, padx=12, pady=12, sticky="ew")
        header.grid_columnconfigure(2, weight=1)

        ctk.CTkLabel(header, text="New Message", font=ctk.CTkFont(size=16, weight="bold")).grid(
            row=0, column=0, padx=12, pady=10, sticky="w"
        )

        btn_refresh_users = ctk.CTkButton(header, text="Refresh Recipients", width=140, command=self._refresh_recipients)
        btn_refresh_users.grid(row=0, column=1, padx=10, pady=10)

        row_to = ctk.CTkFrame(tab, corner_radius=12)
        row_to.grid(row=1, column=0, padx=12, pady=(0, 10), sticky="ew")
        row_to.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(row_to, text="To:", width=60).grid(row=0, column=0, padx=12, pady=12, sticky="w")
        self.cmb_recipient = ctk.CTkComboBox(row_to, values=[], width=420)
        self.cmb_recipient.grid(row=0, column=1, padx=12, pady=12, sticky="w")

        self.txt_body = ctk.CTkTextbox(tab)
        self.txt_body.grid(row=2, column=0, padx=12, pady=(0, 10), sticky="nsew")

        btn_send = ctk.CTkButton(tab, text="Encrypt & Send", height=44, command=self._send_message)
        btn_send.grid(row=3, column=0, padx=12, pady=(0, 12), sticky="ew")

    # -------------------- Actions --------------------
    def _on_enter_pressed(self) -> None:
        if self.session is None and self.frame_login.winfo_ismapped():
            self._login()

    def _check_password_strength(self, _event=None) -> None:
        if not self.ent_pass or not self.lbl_strength:
            return
        pwd = self.ent_pass.get()
        if not pwd:
            self.lbl_strength.configure(text="")
            return

        length = len(pwd)
        has_digit = any(ch.isdigit() for ch in pwd)
        has_upper = any(ch.isupper() for ch in pwd)
        has_lower = any(ch.islower() for ch in pwd)

        if length < 6:
            self.lbl_strength.configure(text="Weak password (min 6 chars)", text_color="#ff6b6b")
        elif length >= 10 and has_digit and has_upper and has_lower:
            self.lbl_strength.configure(text="Strong password ✅", text_color="#4cd964")
        else:
            self.lbl_strength.configure(text="Medium password (add digit + upper)", text_color="#ffd60a")

    def _register(self) -> None:
        if not self.ent_user or not self.ent_pass:
            return
        username = self.ent_user.get().strip()
        password = self.ent_pass.get()

        if not username or not password:
            messagebox.showwarning("Warning", "Username and password cannot be empty.")
            return

        try:
            register_user(self.db, self.keystore, username, password)
            messagebox.showinfo("Success", "Registration successful. You can now login.")
        except Exception as e:
            messagebox.showerror("Registration Error", str(e))

    def _login(self) -> None:
        if not self.ent_user or not self.ent_pass:
            return
        username = self.ent_user.get().strip()
        password = self.ent_pass.get()

        if not username or not password:
            messagebox.showwarning("Warning", "Username and password cannot be empty.")
            return

        try:
            self.session = login_user(self.db, self.keystore, username, password)
            if self.lbl_current_user:
                self.lbl_current_user.configure(text=f"User: {self.session.username}")

            self.frame_login.grid_forget()
            self.frame_main.grid(row=0, column=0, padx=18, pady=18, sticky="nsew")

            self._refresh_recipients()
            self._refresh_inbox()
        except Exception as e:
            messagebox.showerror("Login Failed", str(e))

    def _logout(self) -> None:
        self.session = None

        if self.tree_inbox:
            for iid in self.tree_inbox.get_children():
                self.tree_inbox.delete(iid)

        if self.txt_body:
            self.txt_body.delete("1.0", "end")
        if self.cmb_recipient:
            self.cmb_recipient.configure(values=[])
            self.cmb_recipient.set("")

        self.frame_main.grid_forget()
        self.frame_login.grid(row=0, column=0, padx=18, pady=18, sticky="nsew")

    def _refresh_recipients(self) -> None:
        if not self.session or not self.cmb_recipient:
            return
        try:
            users = self.service.list_recipients(self.session)
            self.cmb_recipient.configure(values=users)
            self.cmb_recipient.set(users[0] if users else "")
        except Exception as e:
            messagebox.showerror("Error", f"Could not retrieve recipient list: {e}")

    def _refresh_inbox(self) -> None:
        if not self.session or not self.tree_inbox:
            return
        try:
            rows = self.service.list_inbox(self.session, limit=50)

            for iid in self.tree_inbox.get_children():
                self.tree_inbox.delete(iid)

            for (msg_id, sender, created_at) in rows:
                self.tree_inbox.insert("", "end", values=(msg_id, sender, created_at))
        except Exception as e:
            messagebox.showerror("Error", f"Could not refresh inbox: {e}")

    def _send_message(self) -> None:
        if not self.session or not self.cmb_recipient or not self.txt_body:
            return
        recipient = (self.cmb_recipient.get() or "").strip()
        plaintext = self.txt_body.get("1.0", "end").strip()

        if not recipient:
            messagebox.showwarning("Warning", "Select a recipient.")
            return
        if not plaintext:
            messagebox.showwarning("Warning", "Message cannot be empty.")
            return
        if recipient == self.session.username:
            messagebox.showwarning("Warning", "You cannot send a message to yourself.")
            return

        try:
            msg_id = self.service.send_message(self.session, recipient, plaintext)
            messagebox.showinfo("Success", f"Message sent. (ID={msg_id})")
            self.txt_body.delete("1.0", "end")
        except Exception as e:
            messagebox.showerror("Send Error", str(e))

    def _read_selected_message(self) -> None:
        if not self.session or not self.tree_inbox:
            return
        sel = self.tree_inbox.selection()
        if not sel:
            messagebox.showwarning("Warning", "Select a message first.")
            return

        values = self.tree_inbox.item(sel[0], "values")
        if not values:
            return

        msg_id = int(values[0])
        self._read_message_by_id(msg_id)

    def _read_message_by_id(self, msg_id: int) -> None:
        if not self.session:
            return
        try:
            res: ReadResult = self.service.read_message(self.session, msg_id)

            sig_line = "✅ Signature verified" if res.signature_valid else "❌ Signature verification failed"
            hash_line = "✅ Hash verified" if getattr(res, "hash_valid", False) else "❌ Hash verification failed"

            title = f"Message (ID={msg_id})"

            header = (
                f"From: {res.msg.sender}\n"
                f"To: {res.msg.recipient}\n"
                f"At: {res.msg.created_at}\n\n"
                f"{sig_line}\n"
                f"{hash_line}\n"
            )

            messagebox.showinfo(title, header + "\n" + res.plaintext)

        except Exception as e:
            messagebox.showerror("Read Error", str(e))