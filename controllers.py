# -*- coding: utf-8 -*-
"""
Controller module of the Network Monitoring application.
Bridges IHM Views and Database Models, and implements the network anomaly detection rules.
"""

from database import DatabaseManager
from parser import WiresharkParser
import numpy as np

class NetworkController:
    def __init__(self):
        """Initialise la base de donnees, le parseur et les variables d'etat."""
        self.db_manager = DatabaseManager()
        self.parser = WiresharkParser()
        self.db_connected = False
        
        # Tenter une premiere connexion automatique avec les parametres par defaut
        self.try_auto_connect()

    def try_auto_connect(self):
        """Tente une connexion automatique au demarrage."""
        success, _ = self.db_manager.connect()
        if success:
            self.db_connected = True
            self.db_manager.initialize_schema()

    def is_db_connected(self):
        """Retourne True si la connexion a la base est active."""
        if not self.db_connected:
            return False
        # Verifier si la connexion MySQL reelle est toujours ouverte
        try:
            return self.db_manager.connection.is_connected()
        except Exception:
            self.db_connected = False
            return False

    def update_db_connection(self, host, port, user, password, database):
        """Met a jour les parametres de connexion et tente de se connecter."""
        # Fermer l'ancienne connexion
        self.db_manager.close()
        self.db_connected = False
        
        success, message = self.db_manager.connect(
            host=host, port=port, user=user, password=password, database=database
        )
        
        if success:
            self.db_connected = True
            init_success, init_msg = self.db_manager.initialize_schema()
            if not init_success:
                return False, f"Connexion etablie mais {init_msg}"
            return True, "Connexion etablie et tables initialisees avec succes"
        else:
            return False, message

    def import_wireshark_log(self, file_path):
        """
        Gere l'ingestion complete d'un fichier log Wireshark :
        Parsing -> Insertion en Base (Protocoles, Flux, Paquets) -> Detection d'anomalies -> Statistiques.
        """
        if not self.is_db_connected():
            return False, "Base de donnees non connectee."

        try:
            # A. Parsing du fichier avec Pandas et Regex
            df = self.parser.parse_file(file_path)
            if df.empty:
                return False, "Le fichier ne contient aucun paquet lisible ou le format est incorrect."

            total_parsed = len(df)

            # B. Insertion des Protocoles uniques
            protocols = df['protocol'].unique().tolist()
            protocol_map = self.db_manager.insert_protocols_bulk(protocols)

            # C. Insertion des Flux uniques (conversations)
            # Remplacer les valeurs NaN de pandas par None pour la base de donnees
            df_flux = df[['ip_source', 'ip_destination', 'port_source', 'port_destination', 'protocol']].copy()
            df_flux['port_source'] = df_flux['port_source'].replace({np.nan: None})
            df_flux['port_destination'] = df_flux['port_destination'].replace({np.nan: None})
            
            # Recuperer l'ID du protocole pour chaque ligne
            df_flux['protocole_id'] = df_flux['protocol'].map(protocol_map)
            
            # Recuperer les flux uniques pour insertion
            unique_flux_df = df_flux.drop_duplicates(subset=['ip_source', 'ip_destination', 'port_source', 'port_destination', 'protocole_id'])
            flux_list = unique_flux_df.to_dict('records')
            
            flux_map = self.db_manager.insert_flux_bulk(flux_list)

            # D. Préparation et insertion des Paquets en masse (batch)
            packets_list = []
            for _, row in df.iterrows():
                # Obtenir la cle du flux pour recuperer son ID
                p_src = None if np.isnan(row['port_source']) else int(row['port_source'])
                p_dst = None if np.isnan(row['port_destination']) else int(row['port_destination'])
                prot_id = protocol_map.get(row['protocol'])
                
                flux_key = (row['ip_source'], row['ip_destination'], p_src, p_dst, prot_id)
                flux_id = flux_map.get(flux_key)

                packets_list.append({
                    "timestamp": row['timestamp'],
                    "taille": row['taille'],
                    "info": row['info'],
                    "flags_tcp": row['flags_tcp'],
                    "flux_id": flux_id
                })

            # Insertion en batch des paquets
            insert_success = self.db_manager.insert_packets_bulk(packets_list)
            if not insert_success:
                return False, "Erreur lors de l'insertion en masse des paquets."

            # E. Lancement de la detection d'anomalies
            self.run_anomaly_detection(df)

            # F. Generation des agregations statistiques horaires
            self.db_manager.generate_hourly_statistics()

            return True, f"Importation reussie : {total_parsed} paquets charges en base de donnees."

        except Exception as e:
            return False, f"Erreur lors de l'importation : {str(e)}"

    def run_anomaly_detection(self, df):
        """
        Analyse les paquets charges a la recherche d'anomalies de securite ou reseau.
        Genere des alertes en base de donnees.
        """
        # 1. Detection de Scan de Ports (Plus de 1000 paquets SYN sans ACK)
        # On cible les paquets qui contiennent SYN mais pas ACK
        syn_no_ack_mask = df['flags_tcp'].str.contains('SYN', na=False) & ~df['flags_tcp'].str.contains('ACK', na=False)
        df_syn = df[syn_no_ack_mask]
        
        if not df_syn.empty:
            # Compter par IP source
            syn_counts = df_syn.groupby('ip_source').size()
            for ip_src, count in syn_counts.items():
                if count > 1000:
                    self.db_manager.insert_alerte(
                        niveau="critique",
                        message=f"Scan de ports potentiel detecte : {count} paquets SYN sans ACK envoyes par l'IP {ip_src}.",
                        type_alerte="Port_Scan"
                    )

        # 2. Detection de Taux de Perte / Retransmissions eleve
        # On verifie le ratio de paquets contenant "Retransmission" dans l'info
        retrans_mask = df['info'].str.contains('retransmission|Retransmission', case=False, na=False)
        retrans_count = df[retrans_mask].shape[0]
        total_count = df.shape[0]
        
        if total_count > 0:
            retrans_rate = (retrans_count / total_count) * 100
            if retrans_rate > 5.0:
                self.db_manager.insert_alerte(
                    niveau="avertissement",
                    message=f"Taux de retransmission anormalement eleve detecte : {retrans_rate:.2f}% des paquets.",
                    type_alerte="Trafic_Perte"
                )

        # 3. Detection de debit / volume suspect (Volume total > 50 Mo sur la capture)
        total_volume = df['taille'].sum()
        if total_volume > 50 * 1024 * 1024:
            vol_mo = total_volume / (1024 * 1024)
            self.db_manager.insert_alerte(
                niveau="avertissement",
                message=f"Volume de donnees suspect detecte sur la capture : {vol_mo:.2f} Mo transferes.",
                type_alerte="Volume_Anomalie"
            )

    def clear_all_data(self):
        """Vide le contenu de toutes les tables."""
        if not self.is_db_connected():
            return False
        return self.db_manager.clear_database()

    # --- Accesseurs de donnees pour la vue ---

    def get_kpis(self):
        """Retourne les KPIs du tableau de bord."""
        return self.db_manager.get_kpis()

    def get_top_protocols(self):
        """Retourne le Top des protocoles au format dict {nom: nb_paquets}."""
        data = self.db_manager.get_top_protocols()
        return {item['protocole']: item['nb_paquets'] for item in data}

    def get_top_ips(self):
        """Retourne le Top des IP sources au format dict {ip: nb_paquets}."""
        data = self.db_manager.get_top_source_ips()
        return {item['ip']: item['nb_paquets'] for item in data}

    def get_alerts(self):
        """Retourne la liste des alertes."""
        return self.db_manager.get_recent_alerts()

    def get_most_recent_alert(self):
        """Retourne l'alerte la plus recente sous forme de dict, ou None."""
        alerts = self.db_manager.get_recent_alerts()
        if alerts:
            return alerts[0]
        return None

    def get_packets(self, limit=100, offset=0):
        """Retourne une page de paquets detaillee."""
        return self.db_manager.get_packets_summary(limit, offset)
