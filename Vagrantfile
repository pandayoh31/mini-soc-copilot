# Mini SOC Copilot — infrastructure du lab en code (Vagrant + VirtualBox)
#
#   vagrant up soc-lab     -> Wazuh 4.14 + Docker (n8n, Postgres, Ollama) + intégration Wazuh -> n8n
#   vagrant up victime     -> cible Ubuntu + agent Wazuh (à lancer APRÈS soc-lab)
#
# Réseau : réseau privé d'hôte VirtualBox 192.168.56.0/24 (DHCP .101-.254, on prend des IP fixes hors plage).
# Kali n'est pas géré ici : on réutilise ta VM Kali existante (carte 2 en réseau privé d'hôte).

Vagrant.configure("2") do |config|
  config.vm.box = "bento/ubuntu-24.04"
  config.vm.box_check_update = false

  # --- soc-lab : SIEM + orchestration + LLM -------------------------------
  config.vm.define "soc-lab", primary: true do |s|
    s.vm.hostname = "soc-lab"
    s.vm.network "private_network", ip: "192.168.56.10"
    s.vm.provider "virtualbox" do |vb|
      vb.name   = "soc-lab"
      vb.memory = 16384   # Wazuh (~6 Go) + Ollama qwen2.5:7b (~5 Go) + n8n/Postgres
      vb.cpus   = 6
    end
    s.vm.provision "shell", path: "provision/soc-lab.sh"
  end

  # --- victime : cible des attaques ---------------------------------------
  config.vm.define "victime", autostart: false do |v|
    v.vm.hostname = "victime"
    v.vm.network "private_network", ip: "192.168.56.20"
    v.vm.provider "virtualbox" do |vb|
      vb.name   = "victime"
      vb.memory = 2048
      vb.cpus   = 1
    end
    v.vm.provision "shell", path: "provision/victime.sh"
  end
end
