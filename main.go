package main

import (
	"Passport/guichet"
	"flag"
	"log"
)

func main () {

	config_list := flag.Bool("list", false, "Liste des configurations")
	config_debug := flag.Bool("debug", false, "Active le mode debug")
	config_run := flag.String("run", "", "Lancement de la génération des certificats")
	config_force := flag.Bool("force", false, "Force la regénération des certificat si la limité n'est pas dépassé")

	flag.Parse()

	if *config_debug {
		log.Println("[DEBUG] Enabled")
	}

	if *config_list {
		guichet.ShowList()
	} else if *config_run != "" {
		config := guichet.GetProfile(*config_run)
		acme := guichet.Load(config, *config_run)
		if *config_force {
			acme.Force = *config_force
		}
		acme.Run()
	}

}