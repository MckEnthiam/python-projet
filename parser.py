# -*- coding: utf-8 -*-
"""
Wireshark Plain Text Log Parser.
Extracts network packet metadata from Wireshark plain text log exports using regex and pandas.
"""

import re
import pandas as pd

class WiresharkParser:
    def __init__(self):
        """Initialise le parseur avec les motifs d'expressions regulieres."""
        # Motif robuste pour capturer la ligne de resume du paquet Wireshark
        # Supporte les formats avec ou sans le separateur -> entre les adresses IP
        self.packet_pattern = re.compile(
            r'^\s*(\d+)\s+([\d\.]+)\s+([^\s]+)\s+(?:->\s+)?([^\s]+)\s+([a-zA-Z0-9\-\.\_]+)\s+(\d+)\s+(.*)$'
        )
        
        # Motif pour extraire les ports TCP/UDP de la colonne Info (ex: 49152 -> 8443)
        self.ports_pattern = re.compile(r'^(\d+)\s*(?:->|→)\s*(\d+)')

    def parse_file(self, file_path):
        """
        Lit un fichier exporte de Wireshark au format texte brut et en extrait les trames.
        Retourne un DataFrame Pandas.
        """
        packets_data = []

        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                # Retirer les retours a la ligne et les espaces superflus
                clean_line = line.strip()
                if not clean_line:
                    continue

                # Ignorer l'en-tete s'il est present
                if clean_line.startswith("No.") or "Time" in clean_line and "Source" in clean_line:
                    continue

                # Tenter de faire correspondre la ligne
                match = self.packet_pattern.match(clean_line)
                if match:
                    packet_no = int(match.group(1))
                    timestamp = float(match.group(2))
                    ip_src = match.group(3)
                    ip_dst = match.group(4)
                    protocol = match.group(5)
                    length = int(match.group(6))
                    info = match.group(7)

                    # Initialiser les ports a None
                    port_src = None
                    port_dst = None
                    flags_tcp = ""

                    # Extraction specifique des ports si le protocole semble etre TCP ou UDP
                    # ou si le format d'Info commence par un port (ex: 50123 -> 80)
                    port_match = self.ports_pattern.search(info)
                    if port_match:
                        port_src = int(port_match.group(1))
                        port_dst = int(port_match.group(2))

                    # Extraction des flags TCP s'il s'agit de TCP
                    if "TCP" in protocol.upper():
                        # Chercher les chaines de type [SYN], [SYN, ACK], [ACK], etc. dans les crochets
                        brackets = re.findall(r'\[(.*?)\]', info)
                        flags = []
                        valid_flags = ["SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR"]
                        for item in brackets:
                            # Separer par virgule ou espace pour detecter les flags
                            parts = [p.strip().upper() for p in re.split(r'[\s,]+', item)]
                            for p in parts:
                                if p in valid_flags:
                                    flags.append(p)
                        if flags:
                            # Supprimer les doublons et joindre avec des virgules
                            flags_tcp = ", ".join(list(dict.fromkeys(flags)))

                    # Ajouter la trame
                    packets_data.append({
                        "no": packet_no,
                        "timestamp": timestamp,
                        "ip_source": ip_src,
                        "ip_destination": ip_dst,
                        "port_source": port_src,
                        "port_destination": port_dst,
                        "protocol": protocol,
                        "taille": length,
                        "flags_tcp": flags_tcp,
                        "info": info
                    })

        # Conversion en DataFrame Pandas pour faciliter le traitement
        if not packets_data:
            return pd.DataFrame(columns=[
                "no", "timestamp", "ip_source", "ip_destination", 
                "port_source", "port_destination", "protocol", 
                "taille", "flags_tcp", "info"
            ])
            
        return pd.DataFrame(packets_data)
