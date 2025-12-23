python -m venv venv
source venv/bin/activate
pip install -r requirments.txt


# To run feed only just to capture the images (if you know the ip,port,substream foramt):

python discovery.py --feedonly -u "admin" -p "pass" -ip "192.168.1.10" -port "554" -s "/unicast/c{}/s0/live"


# To run the discovery with the feed mechanism (to discover channel,ip,port,substreamformat and capture the images on found images)

python discovery.py -u "admin" -p "pass" --feed


# To run just the discovery and not need to capture the images:

python discovery.py -u "admin" -p "pass"



<!-- to get macadress unique identifier device_id:  -->
ip route show default | awk '{print $5}' | head -1 | xargs -I {} cat /sys/class/net/{}/address

<!-- to get the current tailscale ip: -->
tailscale ip -4

<!-- to get the tailscale machine name of current device: -->
tailscale status --peers=false | head -1 | awk '{print $2}'


<!-- to get the status table of all the tailscale machines: -->
tailscale status --self


<!-- to get the tailscale/host user/name: -->
whoami / logname 

