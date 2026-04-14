# Hybrid NIDS using Suricata + Machine Learning

## Architecture

Suricata → ML Collector → FastAPI Backend → Database → React Dashboard

## Components

- backend/ → FastAPI API
- collector/ → Suricata log parser + ML predictor
- ml-model/ → Training scripts and model files
- frontend/ → React dashboard



for starting the website both backend  and frontend
sudo bash ~/Hybrid-NIDS-FYP/start.sh  


attacks
sudo bash ~/Hybrid-NIDS-FYP/attack_demo.sh --loop



see suricata  

watch -n 10 'ps aux | grep suricata | grep -v grep | awk "{print \$3}"'

then
curl -s "http://testmynids.org/uid/index.html"
wc -l /var/log/suricata/eve.json

batch to load existing alerts
cd ~/Hybrid-NIDS-FYP/collector
python collector.py --batch 2>/dev/null


continous collector
cd ~/Hybrid-NIDS-FYP/collector
python collector.py 2>/dev/null &




suricata 
sudo pkill -9 suricata
sleep 2
sudo rm -f /var/run/suricata.pid
sudo rm -f /run/suricata.pid
sleep 1
sudo suricata -c /etc/suricata/suricata.yaml -i enp0s3 -D