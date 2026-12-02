# Installing Shuffle (SOAR) with Docker on Ubuntu Server 24.04

Step-by-step installation of [Shuffle](https://github.com/Shuffle/Shuffle), an open-source SOAR platform, on a dedicated Ubuntu Server VM using Docker Compose.

> Scope: installation only. Workflows, integrations and configuration are not covered here.

Tested on: Ubuntu Server 24.04 LTS inside VirtualBox, Docker Engine with the Compose plugin, Shuffle cloned from the official repository (OpenSearch 3.2.0 image pulled by the compose file).

---

## Requirements

| Item | Recommended |
|---|---|
| OS | Ubuntu Server 24.04 LTS (fresh install) |
| RAM | 4 GB minimum, 5 GB or more recommended (the official guide lists 2 GB as the bare minimum) |
| CPU | 2 vCPU |
| Disk | 40 GB |
| Network | Internet access (Docker and Shuffle images are several GB) |
| Account | A user with `sudo` rights |

Replace `<SERVER_IP>` below with the IP address of the Shuffle server. A fixed IP (static or DHCP reservation) is recommended.

---

## 1. Prepare the server

```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install ca-certificates curl git
```

Check the network:

```bash
ip a
ping -c2 8.8.8.8
ping -c2 google.com
```

If the second ping fails, fix DNS before continuing.

---

## 2. Install Docker Engine and the Compose plugin

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Allow your user to run Docker without `sudo`:

```bash
sudo usermod -aG docker $USER
newgrp docker
```

Test Docker:

```bash
docker run --rm hello-world
docker compose version
```

---

## 3. Download Shuffle

```bash
cd /opt
sudo git clone https://github.com/Shuffle/Shuffle
sudo chown -R $USER:$USER /opt/Shuffle
cd /opt/Shuffle
```

---

## 4. Prepare OpenSearch (database prerequisites)

OpenSearch needs a data folder with the right owner, swap disabled, and a higher memory-map limit.

```bash
cd /opt/Shuffle

# Database folder owned by the OpenSearch user (uid 1000)
mkdir -p shuffle-database
sudo chown -R 1000:1000 shuffle-database

# Disable swap now and after reboot
sudo swapoff -a
sudo sed -i '/ swap / s/^/#/' /etc/fstab

# Raise vm.max_map_count now and after reboot
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-shuffle.conf
sudo sysctl --system
```

Verify:

```bash
sysctl vm.max_map_count     # should print 262144
```

If `chown` complains that the user does not exist, create it first with `sudo useradd opensearch` and run `chown` again.

---

## 5. Set the server address in `.env`

```bash
cd /opt/Shuffle
nano .env
```

Find the line `OUTER_HOSTNAME=` and set it to the server IP:

```
OUTER_HOSTNAME=<SERVER_IP>
```

Save and exit (`Ctrl+O`, `Enter`, `Ctrl+X`), then check:

```bash
grep OUTER_HOSTNAME .env
```

---

## 6. Start Shuffle

```bash
cd /opt/Shuffle
docker compose up -d
```

The first start downloads several images (a few GB). On a slow connection this can take many minutes. If the download is interrupted (`Ctrl+C` or a network drop), run the same command again. Finished layers are kept.

To pull images one at a time on an unstable connection:

```bash
docker compose pull
docker compose up -d
```

A warning such as `mount of type volume should not define bind option` is harmless.

---

## 7. Verify the installation

Wait 3 to 5 minutes (OpenSearch starts slowly), then:

```bash
docker compose ps
```

All five containers should show `Up`.

Open the web interface from a browser:

| URL | Notes |
|---|---|
| `http://<SERVER_IP>:3001` | HTTP |
| `https://<SERVER_IP>:3443` | HTTPS with a self-signed certificate (accept the browser warning) |

Shuffle has no default username or password. On the first visit you create the admin account.

Optional log checks:

```bash
docker logs shuffle-backend --tail 20
docker logs shuffle-opensearch --tail 20
```

Before the admin account exists, the backend logs show `Missing authentication` and `No users - redirecting for management user`. This is expected.

---

## Ports used

| Port | Service |
|---|---|
| 3001 | Web UI (HTTP) |
| 3443 | Web UI (HTTPS) |
| 5001 | Backend API |
| 9200 | OpenSearch |
| 3002 / 3444 | `shuffle-security` service (HTTP / HTTPS) |

The compose file publishes these on all interfaces. Do not expose ports 5001 and 9200 to untrusted networks. Restrict access with a firewall (for example UFW or your network firewall) and only allow the ports you need, such as 3001 or 3443 from trusted hosts.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `opensearch` container keeps restarting | `sysctl vm.max_map_count` must be `262144`. Folder `shuffle-database` must be owned by `1000:1000`. Make sure the VM has enough RAM. Read `docker logs shuffle-opensearch --tail 50`. |
| Web page does not load | Wait a few minutes after start. Check `docker compose ps`. Check the firewall between your PC and the server. |
| `permission denied` on Docker commands | Run `newgrp docker`, or log out and back in after `usermod -aG docker $USER`. |
| Image download fails or stalls | Check internet and DNS from the server, then run `docker compose up -d` again. |
| Backend logs show `No such image` for app images right after the first start | Seen on a working install. If workflows later fail to run, read `docker logs shuffle-orborus --tail 30`. |

---

## Stop, start and remove

```bash
cd /opt/Shuffle

docker compose stop          # stop containers, keep data
docker compose start         # start them again
docker compose down          # remove containers, keep the shuffle-database folder
```

---

## References

- Shuffle repository and install guide: https://github.com/Shuffle/Shuffle
- Shuffle documentation: https://shuffler.io/docs
- Docker Engine on Ubuntu: https://docs.docker.com/engine/install/ubuntu/
