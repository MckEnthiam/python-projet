# -*- coding: utf-8 -*-
"""
View module of the Network Monitoring application.
Implements the Tkinter GUI containing the Dashboard, Log Parser, Alerts, and Settings screens.
"""

from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import config


class CanvasBarChart(tk.Canvas):
    """Un composant graphique simple pour afficher un diagramme en barres sur un Canvas Tkinter."""
    def __init__(self, parent, width=350, height=200, **kwargs):
        super().__init__(parent, width=width, height=height, **kwargs)
        self.width = width
        self.height = height

    def draw_chart(self, title, data_dict):
        """
        Dessine le diagramme.
        data_dict: dict de type {label: valeur}
        """
        self.delete("all")

        # Titre
        self.create_text(
            self.width / 2, 20,
            text=title,
            anchor="center"
        )

        if not data_dict:
            self.create_text(
                self.width / 2, self.height / 2,
                text="Aucune donnee disponible",
                anchor="center"
            )
            return

        # Parametres de mise en page
        padding_left = 60
        padding_right = 20
        padding_top = 40
        padding_bottom = 30

        chart_w = self.width - padding_left - padding_right
        chart_h = self.height - padding_top - padding_bottom

        labels = list(data_dict.keys())
        values = list(data_dict.values())
        max_val = max(values) if values else 1

        n = len(labels)
        bar_gap = 10
        total_gaps_w = bar_gap * (n - 1) if n > 1 else 0
        bar_w = (chart_w - total_gaps_w) / n if n > 0 else chart_w

        # Ligne de base
        self.create_line(
            padding_left, self.height - padding_bottom,
            self.width - padding_right, self.height - padding_bottom
        )

        for i in range(n):
            val = values[i]
            lbl = labels[i]

            if len(lbl) > 8:
                lbl = lbl[:6] + ".."

            h = (val / max_val) * chart_h if max_val > 0 else 0

            x1 = padding_left + i * (bar_w + bar_gap)
            y1 = self.height - padding_bottom - h
            x2 = x1 + bar_w
            y2 = self.height - padding_bottom

            self.create_rectangle(x1, y1, x2, y2, fill="SystemHighlight")

            self.create_text(
                (x1 + x2) / 2, y1 - 8,
                text=str(val),
                anchor="center"
            )

            self.create_text(
                (x1 + x2) / 2, y2 + 12,
                text=lbl,
                anchor="center"
            )


class MainWindow(tk.Tk):
    def __init__(self, controller):
        """Initialise la fenetre principale et ses composants."""
        super().__init__()
        self.controller = controller

        self.title("Supervision Reseau et Analyse de Logs - Wireshark Parser")
        self.geometry("1080x720")

        # Menu bar natif Tkinter
        self.create_menubar()
        self.create_main_container()

        self.show_view("dashboard")

    def create_menubar(self):
        """Cree le menu bar natif Tkinter."""
        menubar = tk.Menu(self)
        self.config(menu=menubar)

        nav_items = [
            ("dashboard", "Tableau de Bord"),
            ("parser", "Import & Logs"),
            ("alerts", "Alertes Securite"),
            ("settings", "Configuration DB"),
        ]

        for view_name, display_name in nav_items:
            menubar.add_command(
                label=display_name,
                command=lambda name=view_name: self.show_view(name)
            )

        self.menubar = menubar
        self.nav_items = nav_items

    def create_main_container(self):
        """Cree le conteneur principal ou s'afficheront les differentes vues."""
        self.container = tk.Frame(self)
        self.container.pack(fill="both", expand=True, padx=10, pady=10)
        self.container.grid_columnconfigure(0, weight=1)
        self.container.grid_rowconfigure(0, weight=1)

        self.views = {
            "dashboard": DashboardView(self.container, self.controller),
            "parser": LogParserView(self.container, self.controller),
            "alerts": AlertsView(self.container, self.controller),
            "settings": SettingsView(self.container, self.controller),
        }

        for view in self.views.values():
            view.grid(row=0, column=0, sticky="nsew")

    def show_view(self, name):
        """Affiche la vue specifiee."""
        for view in self.views.values():
            view.grid_remove()

        self.views[name].grid()
        self.views[name].on_show()


# ---------------------------------------------------------------------------
# Vues
# ---------------------------------------------------------------------------

class DashboardView(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller

        tk.Label(self, text="Tableau de Bord de Supervision", font=("", 14, "bold")).pack(anchor="w", pady=(0, 10))

        # Zone KPIs
        self.kpi_frame = tk.Frame(self)
        self.kpi_frame.pack(fill="x", pady=(0, 10))
        for i in range(4):
            self.kpi_frame.columnconfigure(i, weight=1, uniform="kpi")

        self.kpi_cards = {}
        self.create_kpi_card(0, "Paquets Traites", "total_packets", "0")
        self.create_kpi_card(1, "Volume Total", "total_volume", "0 Ko")
        self.create_kpi_card(2, "Latence Moyenne", "avg_latency", "0.0 ms")
        self.create_kpi_card(3, "Retransmissions TCP", "loss_rate", "0.0 %")

        # Graphiques
        charts_frame = tk.Frame(self)
        charts_frame.pack(fill="both", expand=True)
        charts_frame.columnconfigure(0, weight=1)
        charts_frame.columnconfigure(1, weight=1)
        charts_frame.rowconfigure(0, weight=1)

        self.chart_protocols = CanvasBarChart(charts_frame)
        self.chart_protocols.grid(row=0, column=0, padx=5, pady=5, sticky="nsew")

        self.chart_ips = CanvasBarChart(charts_frame)
        self.chart_ips.grid(row=0, column=1, padx=5, pady=5, sticky="nsew")

        # Dernieres alertes
        self.alerts_summary_frame = tk.LabelFrame(self, text="Dernieres alertes detectees", padx=10, pady=5)
        self.alerts_summary_frame.pack(fill="x", pady=(5, 0))

        self.lbl_no_alerts = tk.Label(
            self.alerts_summary_frame,
            text="Aucune alerte active dans le systeme"
        )
        self.lbl_no_alerts.pack(anchor="w")

    def create_kpi_card(self, col, title, kpi_key, default_value):
        """Cree un widget carte KPI dans la grille."""
        card = tk.LabelFrame(self.kpi_frame, text=title, padx=10, pady=5)
        card.grid(row=0, column=col, padx=5, sticky="nsew")

        lbl_val = tk.Label(card, text=default_value, font=("", 16, "bold"))
        lbl_val.pack(anchor="w")

        self.kpi_cards[kpi_key] = lbl_val

    def on_show(self):
        self.refresh_data()

    def refresh_data(self):
        if not self.controller.is_db_connected():
            return

        kpi_data = self.controller.get_kpis()
        self.kpi_cards["total_packets"].config(text=f"{kpi_data['total_packets']:,}")

        vol_bytes = kpi_data['total_volume']
        if vol_bytes > 1024 * 1024:
            vol_str = f"{vol_bytes / (1024*1024):.2f} Mo"
        elif vol_bytes > 1024:
            vol_str = f"{vol_bytes / 1024:.2f} Ko"
        else:
            vol_str = f"{vol_bytes} octets"
        self.kpi_cards["total_volume"].config(text=vol_str)

        self.kpi_cards["avg_latency"].config(text=f"{kpi_data['avg_latency']:.2f} ms")
        self.kpi_cards["loss_rate"].config(text=f"{kpi_data['loss_rate']:.2f} %")

        top_proto = self.controller.get_top_protocols()
        self.chart_protocols.draw_chart("Top Protocoles (Nb Paquets)", top_proto)

        top_ips = self.controller.get_top_ips()
        self.chart_ips.draw_chart("Top Adresses IP Sources", top_ips)

        recent_alert = self.controller.get_most_recent_alert()
        if recent_alert:
            text = f"[{recent_alert['timestamp']}] {recent_alert['niveau'].upper()} : {recent_alert['message']}"
            self.lbl_no_alerts.config(text=text, fg="red")
        else:
            self.lbl_no_alerts.config(text="Aucune alerte active dans le systeme (Statut Nominal)", fg="green")


class LogParserView(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller

        tk.Label(self, text="Ingestion et Analyse de Fichiers Wireshark", font=("", 14, "bold")).pack(anchor="w", pady=(0, 10))

        # Zone d'action
        action_frame = tk.Frame(self, relief="groove", bd=2, padx=10, pady=8)
        action_frame.pack(fill="x", pady=(0, 10))

        tk.Button(action_frame, text="Importer un fichier Wireshark (.txt)", command=self.import_file).pack(side="left")

        self.lbl_status = tk.Label(action_frame, text="En attente de chargement de fichier...")
        self.lbl_status.pack(side="left", padx=15)

        tk.Button(action_frame, text="Vider la base de donnees", command=self.clear_database).pack(side="right")

        # Table des paquets
        table_frame = tk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        columns = ("no", "time", "src", "dst", "proto", "len", "info")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=15)

        self.tree.heading("no", text="No.")
        self.tree.heading("time", text="Temps")
        self.tree.heading("src", text="Source")
        self.tree.heading("dst", text="Destination")
        self.tree.heading("proto", text="Protocole")
        self.tree.heading("len", text="Longueur")
        self.tree.heading("info", text="Info")

        self.tree.column("no", width=60, anchor="center")
        self.tree.column("time", width=80, anchor="center")
        self.tree.column("src", width=120, anchor="w")
        self.tree.column("dst", width=120, anchor="w")
        self.tree.column("proto", width=80, anchor="center")
        self.tree.column("len", width=80, anchor="center")
        self.tree.column("info", width=400, anchor="w")

        scrollbar_y = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar_y.set)

        scrollbar_y.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

        # Pagination
        pagination_frame = tk.Frame(self, pady=5)
        pagination_frame.pack(fill="x")

        self.btn_prev = tk.Button(pagination_frame, text="Precedent", command=self.prev_page, state="disabled")
        self.btn_prev.pack(side="left")

        self.lbl_page = tk.Label(pagination_frame, text="Page 1", padx=10)
        self.lbl_page.pack(side="left")

        self.btn_next = tk.Button(pagination_frame, text="Suivant", command=self.next_page, state="disabled")
        self.btn_next.pack(side="left")

        self.page_size = 100
        self.current_page = 0
        self.total_packets_count = 0

    def on_show(self):
        self.refresh_packets_list()

    def import_file(self):
        if not self.controller.is_db_connected():
            messagebox.showerror("Erreur de connexion", "Vous devez etre connecte a la base de donnees MySQL pour importer un fichier.")
            return

        file_path = filedialog.askopenfilename(
            title="Selectionner l'export Wireshark Plain Text",
            filetypes=[("Fichiers texte", "*.txt"), ("Tous les fichiers", "*.*")]
        )

        if file_path:
            self.lbl_status.config(text="Analyse du fichier en cours...")
            self.update_idletasks()

            success, message = self.controller.import_wireshark_log(file_path)

            if success:
                self.lbl_status.config(text=message)
                self.current_page = 0
                self.refresh_packets_list()
                messagebox.showinfo("Importation terminee", message)
            else:
                self.lbl_status.config(text="Erreur d'importation")
                messagebox.showerror("Erreur lors de l'importation", message)

    def clear_database(self):
        if not self.controller.is_db_connected():
            return

        confirm = messagebox.askyesno(
            "Confirmation de nettoyage",
            "Voulez-vous vraiment vider toutes les tables de la base de donnees ? Cette action est irreversible."
        )
        if confirm:
            success = self.controller.clear_all_data()
            if success:
                self.lbl_status.config(text="Base de donnees nettoyee.")
                self.current_page = 0
                self.refresh_packets_list()
                messagebox.showinfo("Reussite", "Toutes les tables ont ete videes avec succes.")
            else:
                messagebox.showerror("Erreur", "Erreur lors du nettoyage de la base de donnees.")

    def refresh_packets_list(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        if not self.controller.is_db_connected():
            return

        stats = self.controller.get_kpis()
        self.total_packets_count = stats["total_packets"]

        if self.total_packets_count == 0:
            self.lbl_page.config(text="Aucun paquet charge")
            self.btn_prev.config(state="disabled")
            self.btn_next.config(state="disabled")
            return

        max_page = (self.total_packets_count - 1) // self.page_size
        if self.current_page > max_page:
            self.current_page = max_page

        self.lbl_page.config(text=f"Page {self.current_page + 1} / {max_page + 1} ({self.total_packets_count} paquets)")

        self.btn_prev.config(state="normal" if self.current_page > 0 else "disabled")
        self.btn_next.config(state="normal" if self.current_page < max_page else "disabled")

        offset = self.current_page * self.page_size
        packets = self.controller.get_packets(limit=self.page_size, offset=offset)

        for p in packets:
            ports_info = ""
            if p["port_source"] is not None and p["port_destination"] is not None:
                ports_info = f" {p['port_source']} -> {p['port_destination']}"

            flags_info = f" [{p['flags_tcp']}]" if p["flags_tcp"] else ""

            self.tree.insert(
                "", "end",
                values=(
                    p["id"],
                    f"{p['timestamp']:.6f}",
                    p["ip_source"],
                    p["ip_destination"],
                    p["protocole"],
                    p["taille"],
                    f"{ports_info}{flags_info} {p['info']}"
                )
            )

    def next_page(self):
        self.current_page += 1
        self.refresh_packets_list()

    def prev_page(self):
        self.current_page -= 1
        self.refresh_packets_list()


class AlertsView(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller

        tk.Label(self, text="Journal des Alertes Securite et Performance", font=("", 14, "bold")).pack(anchor="w", pady=(0, 10))

        top_frame = tk.Frame(self)
        top_frame.pack(fill="x", pady=(0, 8))

        tk.Label(top_frame, text="Liste des anomalies detectees dans le reseau. Les alertes sont coloriees selon leur gravite.").pack(side="left")
        tk.Button(top_frame, text="Rafraichir", command=self.refresh_alerts).pack(side="right")

        table_frame = tk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        columns = ("time", "level", "type", "message")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=15)

        self.tree.heading("time", text="Timestamp")
        self.tree.heading("level", text="Niveau")
        self.tree.heading("type", text="Type d'Alerte")
        self.tree.heading("message", text="Description du Message")

        self.tree.column("time", width=150, anchor="center")
        self.tree.column("level", width=120, anchor="center")
        self.tree.column("type", width=150, anchor="w")
        self.tree.column("message", width=450, anchor="w")

        self.tree.tag_configure("critique", background="salmon")
        self.tree.tag_configure("avertissement", background="khaki")
        self.tree.tag_configure("nominal", background="pale green")

        scrollbar_y = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar_y.set)

        scrollbar_y.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

    def on_show(self):
        self.refresh_alerts()

    def refresh_alerts(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        if not self.controller.is_db_connected():
            return

        alerts = self.controller.get_alerts()

        for a in alerts:
            dt_str = a["timestamp"].strftime("%Y-%m-%d %H:%M:%S") if isinstance(a["timestamp"], datetime) else str(a["timestamp"])
            level = a["niveau"].lower()

            tag_name = "nominal"
            if "critique" in level or "critical" in level:
                tag_name = "critique"
            elif "avertissement" in level or "warning" in level:
                tag_name = "avertissement"

            self.tree.insert(
                "", "end",
                values=(
                    dt_str,
                    a["niveau"].upper(),
                    a["type_alerte"],
                    a["message"]
                ),
                tags=(tag_name,)
            )


class SettingsView(tk.Frame):
    def __init__(self, parent, controller):
        super().__init__(parent)
        self.controller = controller

        tk.Label(self, text="Configuration de la Base de Donnees", font=("", 14, "bold")).pack(anchor="w", pady=(0, 15))

        form_frame = tk.LabelFrame(self, text="Parametres de connexion MySQL", padx=20, pady=15)
        form_frame.pack(fill="x", pady=(0, 15))
        form_frame.columnconfigure(1, weight=1)

        self.entries = {}
        fields = [
            ("host",     "Hote MySQL (Host) :",          config.DB_HOST),
            ("port",     "Port MySQL :",                  str(config.DB_PORT)),
            ("user",     "Utilisateur (User) :",          config.DB_USER),
            ("password", "Mot de passe (Password) :",     config.DB_PASSWORD),
            ("database", "Nom de la base de donnees :",   config.DB_NAME),
        ]

        for idx, (key, label_text, default_val) in enumerate(fields):
            tk.Label(form_frame, text=label_text, anchor="w").grid(row=idx, column=0, sticky="w", pady=6, padx=(0, 10))

            show_char = "*" if key == "password" else None
            entry = tk.Entry(form_frame, show=show_char)
            entry.insert(0, default_val)
            entry.grid(row=idx, column=1, sticky="ew", pady=6)
            self.entries[key] = entry

        btn_frame = tk.Frame(self)
        btn_frame.pack(fill="x")

        self.btn_save = tk.Button(btn_frame, text="Tester et Sauvegarder la Connexion", command=self.save_connection)
        self.btn_save.pack(side="left")

        self.lbl_conn_status = tk.Label(btn_frame, text="Statut : Non connecte", fg="red")
        self.lbl_conn_status.pack(side="left", padx=15)

    def on_show(self):
        self.check_connection_status()

    def check_connection_status(self):
        if self.controller.is_db_connected():
            self.lbl_conn_status.config(text="Statut : Connecte", fg="green")
        else:
            self.lbl_conn_status.config(text="Statut : Non connecte", fg="red")

    def save_connection(self):
        host = self.entries["host"].get().strip()
        port_str = self.entries["port"].get().strip()
        user = self.entries["user"].get().strip()
        password = self.entries["password"].get()
        database = self.entries["database"].get().strip()

        try:
            port = int(port_str)
        except ValueError:
            messagebox.showerror("Erreur de format", "Le port doit etre un entier numerique valide.")
            return

        self.btn_save.config(state="disabled")
        self.update_idletasks()

        success, message = self.controller.update_db_connection(
            host=host, port=port, user=user, password=password, database=database
        )

        self.btn_save.config(state="normal")
        self.check_connection_status()

        if success:
            messagebox.showinfo("Connexion Reussie", message)
        else:
            messagebox.showerror("Echec de la Connexion", message)
