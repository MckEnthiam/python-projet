# -*- coding: utf-8 -*-
"""
Database management module for the Network Monitoring application.
Handles connection, schema initialization, data insertion, and metrics aggregation.
"""

import mysql.connector
from mysql.connector import Error
from datetime import datetime
import config

class DatabaseManager:
    def __init__(self):
        """Initialise le gestionnaire de base de donnees."""
        self.connection = None
        self.cursor = None

    def connect(self, host=None, port=None, user=None, password=None, database=None):
        """
        Etablit la connexion avec le serveur MySQL.
        Si la base de donnees n'existe pas, elle sera creee automatiquement.
        """
        # Utiliser les configurations passees ou par defaut
        host = host or config.DB_HOST
        port = port or config.DB_PORT
        user = user or config.DB_USER
        password = password or config.DB_PASSWORD
        db_name = database or config.DB_NAME

        try:
            # Premiere connexion sans base de donnees pour la creer si necessaire
            self.connection = mysql.connector.connect(
                host=host,
                port=port,
                user=user,
                password=password
            )
            self.cursor = self.connection.cursor()
            
            # Creation de la base de donnees si elle n'existe pas
            self.cursor.execute(f"CREATE DATABASE IF NOT EXISTS {db_name} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            self.connection.commit()
            
            # Reconnexion directe a la base de donnees cible
            self.cursor.close()
            self.connection.close()

            self.connection = mysql.connector.connect(
                host=host,
                port=port,
                user=user,
                password=password,
                database=db_name
            )
            self.cursor = self.connection.cursor(dictionary=True)
            return True, "Connexion etablie avec succes"
            
        except Error as err:
            return False, f"Erreur de connexion MySQL : {err.msg}"

    def close(self):
        """Ferme la connexion et le curseur de base de donnees."""
        try:
            if self.cursor:
                self.cursor.close()
            if self.connection and self.connection.is_connected():
                self.connection.close()
        except Error:
            pass

    def initialize_schema(self):
        """Cree les tables necessaires si elles n'existent pas."""
        if not self.connection or not self.connection.is_connected():
            return False, "Non connecte a la base de donnees"

        try:
            # 1. Table protocoles
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS protocoles (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    nom VARCHAR(50) UNIQUE NOT NULL
                ) ENGINE=InnoDB
            """)

            # 2. Table flux (conversations)
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS flux (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    ip_source VARCHAR(45) NOT NULL,
                    ip_destination VARCHAR(45) NOT NULL,
                    port_source INT,
                    port_destination INT,
                    protocole_id INT,
                    FOREIGN KEY (protocole_id) REFERENCES protocoles(id) ON DELETE CASCADE,
                    UNIQUE KEY idx_flux_unique (ip_source, ip_destination, port_source, port_destination, protocole_id)
                ) ENGINE=InnoDB
            """)

            # 3. Table paquets
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS paquets (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    timestamp DOUBLE NOT NULL,
                    taille INT NOT NULL,
                    info TEXT,
                    flags_tcp VARCHAR(50),
                    flux_id INT,
                    FOREIGN KEY (flux_id) REFERENCES flux(id) ON DELETE CASCADE
                ) ENGINE=InnoDB
            """)

            # 4. Table alertes
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS alertes (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    niveau VARCHAR(20) NOT NULL,
                    message TEXT NOT NULL,
                    type_alerte VARCHAR(50) NOT NULL
                ) ENGINE=InnoDB
            """)

            # 5. Table statistiques_horaires
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS statistiques_horaires (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    heure DATETIME UNIQUE NOT NULL,
                    nb_paquets INT DEFAULT 0,
                    volume_octets BIGINT DEFAULT 0,
                    nb_alertes INT DEFAULT 0
                ) ENGINE=InnoDB
            """)

            self.connection.commit()
            return True, "Schema de base de donnees initialise avec succes"
        except Error as err:
            return False, f"Erreur lors de la creation du schema : {err.msg}"

    def execute_query(self, query, params=None):
        """Execute une requete SQL arbitraire et retourne les resultats."""
        if not self.connection or not self.connection.is_connected():
            return []
        try:
            self.cursor.execute(query, params or ())
            return self.cursor.fetchall()
        except Error:
            return []

    def execute_update(self, query, params=None):
        """Execute une requete SQL de mise a jour et valide la transaction."""
        if not self.connection or not self.connection.is_connected():
            return False
        try:
            self.cursor.execute(query, params or ())
            self.connection.commit()
            return True
        except Error:
            self.connection.rollback()
            return False

    def insert_protocols_bulk(self, protocols):
        """Insere une liste de protocoles en base."""
        if not self.connection or not self.connection.is_connected():
            return {}
        
        protocol_ids = {}
        # Recuperer d'abord les protocoles existants
        try:
            self.cursor.execute("SELECT id, nom FROM protocoles")
            for row in self.cursor.fetchall():
                protocol_ids[row['nom']] = row['id']
            
            # Preparer les nouveaux protocoles a inserer
            to_insert = [p for p in protocols if p not in protocol_ids]
            if to_insert:
                query = "INSERT INTO protocoles (nom) VALUES (%s)"
                # Insertion individuelle ou par batch
                for p in to_insert:
                    self.cursor.execute(query, (p,))
                    self.connection.commit()
                    protocol_ids[p] = self.cursor.lastrowid
            
            return protocol_ids
        except Error:
            return {}

    def insert_flux_bulk(self, flux_list):
        """
        Insere une liste de flux en base de donnees.
        Retourne un dictionnaire {(ip_src, ip_dst, p_src, p_dst, prot_id): flux_id}
        """
        if not self.connection or not self.connection.is_connected():
            return {}

        flux_ids = {}
        try:
            # Charger les flux existants pour eviter les doublons et accelerer l'insertion
            self.cursor.execute("SELECT id, ip_source, ip_destination, port_source, port_destination, protocole_id FROM flux")
            for row in self.cursor.fetchall():
                key = (
                    row['ip_source'], 
                    row['ip_destination'], 
                    row['port_source'], 
                    row['port_destination'], 
                    row['protocole_id']
                )
                flux_ids[key] = row['id']

            # Inserer les flux inexistants
            query = """
                INSERT INTO flux (ip_source, ip_destination, port_source, port_destination, protocole_id)
                VALUES (%s, %s, %s, %s, %s)
            """
            for item in flux_list:
                key = (item['ip_source'], item['ip_destination'], item['port_source'], item['port_destination'], item['protocole_id'])
                if key not in flux_ids:
                    # Remplacer les valeurs None par NULL au niveau de la requete MySQL
                    p_src = None if item['port_source'] is None else int(item['port_source'])
                    p_dst = None if item['port_destination'] is None else int(item['port_destination'])
                    
                    self.cursor.execute(query, (item['ip_source'], item['ip_destination'], p_src, p_dst, item['protocole_id']))
                    self.connection.commit()
                    flux_ids[key] = self.cursor.lastrowid
            
            return flux_ids
        except Error:
            return {}

    def insert_packets_bulk(self, packets):
        """
        Insere un grand volume de paquets en une transaction unique.
        """
        if not self.connection or not self.connection.is_connected():
            return False

        query = """
            INSERT INTO paquets (timestamp, taille, info, flags_tcp, flux_id)
            VALUES (%s, %s, %s, %s, %s)
        """
        try:
            # Desactiver l'autocommit pour optimiser les performances de batch
            self.connection.autocommit = False
            
            data_to_insert = []
            for p in packets:
                data_to_insert.append((
                    float(p['timestamp']),
                    int(p['taille']),
                    p['info'],
                    p['flags_tcp'],
                    p['flux_id']
                ))
            
            # Insertion par paquets de 5000 pour ne pas saturer la memoire du serveur MySQL
            chunk_size = 5000
            for i in range(0, len(data_to_insert), chunk_size):
                chunk = data_to_insert[i:i + chunk_size]
                self.cursor.executemany(query, chunk)
                self.connection.commit()
                
            self.connection.autocommit = True
            return True
        except Error:
            self.connection.rollback()
            self.connection.autocommit = True
            return False

    def insert_alerte(self, niveau, message, type_alerte):
        """Insere une alerte de securite ou de performance."""
        query = """
            INSERT INTO alertes (timestamp, niveau, message, type_alerte)
            VALUES (%s, %s, %s, %s)
        """
        return self.execute_update(query, (datetime.now(), niveau, message, type_alerte))

    def insert_statistiques_horaires(self, heure, nb_paquets, volume_octets, nb_alertes):
        """Met a jour ou insere les statistiques horaires."""
        query = """
            INSERT INTO statistiques_horaires (heure, nb_paquets, volume_octets, nb_alertes)
            VALUES (%s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE 
                nb_paquets = VALUES(nb_paquets), 
                volume_octets = VALUES(volume_octets), 
                nb_alertes = VALUES(nb_alertes)
        """
        return self.execute_update(query, (heure, nb_paquets, volume_octets, nb_alertes))

    def clear_database(self):
        """Nettoie toutes les tables de la base de donnees."""
        if not self.connection or not self.connection.is_connected():
            return False
        try:
            self.cursor.execute("SET FOREIGN_KEY_CHECKS = 0")
            self.cursor.execute("TRUNCATE TABLE paquets")
            self.cursor.execute("TRUNCATE TABLE flux")
            self.cursor.execute("TRUNCATE TABLE protocoles")
            self.cursor.execute("TRUNCATE TABLE alertes")
            self.cursor.execute("TRUNCATE TABLE statistiques_horaires")
            self.cursor.execute("SET FOREIGN_KEY_CHECKS = 1")
            self.connection.commit()
            return True
        except Error:
            self.connection.rollback()
            return False

    # --- Requetes d'agregation pour le tableau de bord ---

    def get_kpis(self):
        """Retourne les principaux indicateurs de performance (KPI)."""
        kpis = {
            "total_packets": 0,
            "total_volume": 0,
            "avg_latency": 0.0,
            "loss_rate": 0.0,
            "alerts_count": 0
        }
        
        if not self.connection or not self.connection.is_connected():
            return kpis

        try:
            # 1. Total paquets et Volume
            self.cursor.execute("SELECT COUNT(*) as cnt, SUM(taille) as vol FROM paquets")
            row = self.cursor.fetchone()
            if row and row['cnt'] > 0:
                kpis["total_packets"] = row['cnt']
                kpis["total_volume"] = row['vol'] or 0

            # 2. Nombre d'alertes
            self.cursor.execute("SELECT COUNT(*) as cnt FROM alertes")
            row = self.cursor.fetchone()
            if row:
                kpis["alerts_count"] = row['cnt']

            # 3. Retransmissions TCP et Estimation du taux de paquets perdus
            # On cherche dans le champ info la presence de "retransmission" ou "Retransmission"
            self.cursor.execute("""
                SELECT COUNT(*) as retrans 
                FROM paquets 
                WHERE info LIKE '%retransmission%' OR info LIKE '%Retransmission%'
            """)
            row = self.cursor.fetchone()
            retrans_count = row['retrans'] if row else 0
            if kpis["total_packets"] > 0:
                kpis["loss_rate"] = (retrans_count / kpis["total_packets"]) * 100

            # 4. Latence moyenne (temps ecoule entre SYN et ACK de la poignee de main)
            # Requete simple qui detecte les paires SYN et ACK dans le meme flux avec un petit ecart de temps
            # On calcule la difference de timestamp
            self.cursor.execute("""
                SELECT AVG(p2.timestamp - p1.timestamp) as avg_rtt
                FROM paquets p1
                JOIN paquets p2 ON p1.flux_id = p2.flux_id
                WHERE p1.flags_tcp LIKE '%SYN%' 
                  AND p1.flags_tcp NOT LIKE '%ACK%'
                  AND p2.flags_tcp LIKE '%ACK%'
                  AND p2.timestamp > p1.timestamp
                  AND (p2.timestamp - p1.timestamp) < 2.0
            """)
            row = self.cursor.fetchone()
            if row and row['avg_rtt'] is not None:
                # Convertir en millisecondes
                kpis["avg_latency"] = row['avg_rtt'] * 1000.0
            else:
                # Calcul alternatif : ecart moyen entre paquets successifs dans un meme flux
                self.cursor.execute("""
                    SELECT AVG(diff) as avg_diff
                    FROM (
                        SELECT timestamp - LAG(timestamp) OVER (PARTITION BY flux_id ORDER BY timestamp) as diff
                        FROM paquets
                    ) t
                    WHERE diff IS NOT NULL AND diff < 1.0
                """)
                row = self.cursor.fetchone()
                if row and row['avg_diff'] is not None:
                    kpis["avg_latency"] = row['avg_diff'] * 1000.0

            return kpis
        except Error:
            return kpis

    def get_top_protocols(self):
        """Retourne la repartition des paquets par protocole."""
        query = """
            SELECT pr.nom as protocole, COUNT(pa.id) as nb_paquets, SUM(pa.taille) as volume
            FROM paquets pa
            JOIN flux f ON pa.flux_id = f.id
            JOIN protocoles pr ON f.protocole_id = pr.id
            GROUP BY pr.nom
            ORDER BY nb_paquets DESC
            LIMIT 10
        """
        return self.execute_query(query)

    def get_top_source_ips(self):
        """Retourne le classement des adresses IP sources par paquets et volume."""
        query = """
            SELECT f.ip_source as ip, COUNT(pa.id) as nb_paquets, SUM(pa.taille) as volume
            FROM paquets pa
            JOIN flux f ON pa.flux_id = f.id
            GROUP BY f.ip_source
            ORDER BY nb_paquets DESC
            LIMIT 10
        """
        return self.execute_query(query)

    def get_recent_alerts(self):
        """Retourne les alertes recentes triees du plus recent au plus ancien."""
        query = """
            SELECT timestamp, niveau, message, type_alerte 
            FROM alertes 
            ORDER BY timestamp DESC 
            LIMIT 50
        """
        return self.execute_query(query)

    def get_packets_summary(self, limit=100, offset=0):
        """Retourne la liste detaillee des paquets avec leurs flux et protocoles."""
        query = """
            SELECT pa.id, pa.timestamp, f.ip_source, f.ip_destination, 
                   f.port_source, f.port_destination, pr.nom as protocole, 
                   pa.taille, pa.flags_tcp, pa.info
            FROM paquets pa
            JOIN flux f ON pa.flux_id = f.id
            JOIN protocoles pr ON f.protocole_id = pr.id
            ORDER BY pa.timestamp ASC
            LIMIT %s OFFSET %s
        """
        return self.execute_query(query, (limit, offset))

    def generate_hourly_statistics(self):
        """Genere des aggregations horaires et les enregistre dans la table associee."""
        if not self.connection or not self.connection.is_connected():
            return False
            
        try:
            # Agreger le nombre de paquets et volume par heure sur la base des timestamps (relatifs en secondes convertis en heures)
            # On prend l'heure courante de demarrage comme reference pour simuler les heures de paquets
            # Pour un fichier de logs, nous allons diviser le timestamp relatif par 3600 pour grouper par tranche d'heures de capture
            # Puis enregistrer dans statistiques_horaires
            
            # Compter d'abord le nombre total de paquets
            self.cursor.execute("SELECT COUNT(*) as count FROM paquets")
            total = self.cursor.fetchone()['count']
            if total == 0:
                return True
                
            self.cursor.execute("""
                SELECT 
                    FLOOR(timestamp / 3600) as heure_relative,
                    COUNT(*) as nb_paqs,
                    SUM(taille) as vol
                FROM paquets
                GROUP BY FLOOR(timestamp / 3600)
            """)
            groups = self.cursor.fetchall()
            
            now_dt = datetime.now()
            # Tronquer a l'heure courante
            base_hour = datetime(now_dt.year, now_dt.month, now_dt.day, now_dt.hour, 0, 0)
            
            for g in groups:
                # Simuler les heures de capture
                h_rel = int(g['heure_relative'])
                # Heure = Heure de base + h_rel heures
                simulated_hour = datetime.fromtimestamp(base_hour.timestamp() + h_rel * 3600)
                
                # Nombre d'alertes dans cette tranche de temps (pour simplifier, on distribue les alertes)
                # On recupere les alertes creees durant l'import
                self.cursor.execute("SELECT COUNT(*) as cnt FROM alertes")
                nb_al = self.cursor.fetchone()['cnt']
                # Si plusieurs tranches, on en met une partie sur la tranche
                al_slice = max(1, nb_al // len(groups)) if len(groups) > 0 else 0
                
                self.insert_statistiques_horaires(simulated_hour, g['nb_paqs'], g['vol'], al_slice)
                
            return True
        except Error:
            return False
