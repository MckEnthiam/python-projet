# -*- coding: utf-8 -*-
"""
Application de supervision et monitoring reseau (Log Parser et Dashboard).
Cette application permet d'importer des fichiers logs Wireshark au format texte brut,
de les analyser avec regex et pandas, de les stocker dans une base relationnelle MySQL,
et d'afficher des indicateurs de performance (KPI), des alertes et des statistiques
sur une interface graphique Tkinter.

__author__ = "AKOOSOU Comlavi Didier Ethiam"
"""

import sys
from controllers import NetworkController
from views import MainWindow

def main():
    """Point d'entree principal de l'application."""
    # Instanciation du controleur MVC
    controller = NetworkController()
    
    # Lancement de l'IHM
    app = MainWindow(controller)
    app.mainloop()

if __name__ == "__main__":
    main()
