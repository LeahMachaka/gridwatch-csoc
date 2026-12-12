# Rebuilding the lab

This guide describes the `NetworkSec-Lab` Ubuntu VM, which forwards SSH authentication and Nginx access logs to a GridWatch instance running on the host.

## Create the VM

Create a VirtualBox VM with these settings:

- Name: `NetworkSec-Lab`
- OS: Ubuntu Server 24.04
- Memory: 2048 MB
- CPUs: 2
- Disk: 20 GB
- Network: NAT

In the VM's NAT port forwarding settings, add:

| Name | Protocol | Host IP | Host port | Guest IP | Guest port |
|---|---|---|---:|---|---:|
| SSH | TCP |  | 2222 |  | 22 |
| HTTP | TCP |  | 8080 |  | 80 |

Install Ubuntu Server, then install and enable the required packages:

```sh
sudo apt update
sudo apt install -y openssh-server rsyslog nginx curl
sudo systemctl enable --now ssh rsyslog nginx
```

From the VM, the host is reachable at `10.0.2.2`. The examples below assume GridWatch is listening on host port `8000`. Add `10.0.2.2` to `ALLOWED_HOSTS` in the host's `.env`, then recreate the web service so it loads the updated value:

```sh
docker compose up -d --force-recreate web
```

## Create ingest sources

Create a Source for each source type you plan to use. The command displays its bearer token once. Keep each token private, and do not commit it to the repository.

```sh
docker compose exec web python manage.py create_source lab-linux-auth linux_auth
docker compose exec web python manage.py create_source lab-web-access web_access
docker compose exec web python manage.py create_source lab-windows-security windows_security
docker compose exec web python manage.py create_source lab-sysmon sysmon
docker compose exec web python manage.py create_source lab-firewall firewall
docker compose exec web python manage.py create_source lab-sensor sensor
```

The current lab configuration uses the `linux_auth` and `web_access` sources. Those are the source types with parsers implemented today.

## Install Fluent Bit

Install Fluent Bit on the VM using its official install script:

```sh
curl -fsSL https://raw.githubusercontent.com/fluent/fluent-bit/master/install.sh | sudo sh
```

See the [official Ubuntu installation guide](https://docs.fluentbit.io/manual/installation/downloads/linux/ubuntu.md) for package installation details.

Replace the Fluent Bit configuration with the following example. Substitute the token placeholders with the one-time tokens for the matching sources. Keep the token values in this local configuration only.

```ini
[SERVICE]
    Flush        1
    Log_Level    info

[INPUT]
    Name              tail
    Path              /var/log/auth.log
    Tag               gridwatch.linux_auth
    Key               message
    DB                /var/lib/fluent-bit/auth.db
    Read_from_Head    true

[INPUT]
    Name              tail
    Path              /var/log/nginx/access.log
    Tag               gridwatch.web_access
    Key               message
    DB                /var/lib/fluent-bit/nginx.db
    Read_from_Head    true

[FILTER]
    Name    record_modifier
    Match   gridwatch.*
    Record  host NetworkSec-Lab

[OUTPUT]
    Name                http
    Match               gridwatch.linux_auth
    Host                10.0.2.2
    Port                8000
    URI                 /api/ingest/
    Format              json
    Json_date_key       timestamp
    Json_date_format    iso8601
    Header              Authorization Bearer <LINUX_AUTH_SOURCE_TOKEN>

[OUTPUT]
    Name                http
    Match               gridwatch.web_access
    Host                10.0.2.2
    Port                8000
    URI                 /api/ingest/
    Format              json
    Json_date_key       timestamp
    Json_date_format    iso8601
    Header              Authorization Bearer <WEB_ACCESS_SOURCE_TOKEN>
```

Save the configuration at `/etc/fluent-bit/fluent-bit.conf`. Restrict access to it because it contains bearer tokens:

```sh
sudo chown root:root /etc/fluent-bit/fluent-bit.conf
sudo chmod 600 /etc/fluent-bit/fluent-bit.conf
sudo systemctl restart fluent-bit
sudo systemctl status fluent-bit
```

If Fluent Bit is configured to run as a dedicated service user, make sure that user can read the protected configuration without making the tokens world-readable.

## Attack tools

The attacks recorded in [docs/results.md](results.md) were initiated from inside `NetworkSec-Lab` against the VM's own SSH and Nginx services. Hydra was used for SSH login attempts, Nikto for web scanning, and curl for targeted web requests. Local account creation and sudo failure tests were performed on the VM itself. Running attacks from the target VM means their source address is `127.0.0.1`.

For traffic sent from the host through the NAT port forward, the VM sees the source address `10.0.2.2`.

## Generate test events

Run these commands from the host. SSH connects through the NAT port forward. Enter an incorrect password for the SSH login attempt.

```sh
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -p 2222 "${VM_ACCOUNT}@127.0.0.1"
ssh -p 2222 "${UNKNOWN_ACCOUNT}@127.0.0.1"
ssh -p 2222 "${VM_ACCOUNT}@127.0.0.1" 'sudo id'
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/gridwatch-missing-page
```

Set `VM_ACCOUNT` to the authorized Ubuntu account and `UNKNOWN_ACCOUNT` to a nonexistent account name for the test. The first SSH command generates a failed password attempt when an incorrect password is entered. The second tests an unknown account. The remaining commands generate a sudo event, a normal web request, and an HTTP 404 request.

Sign in to GridWatch and open the event search page to review ingested events. Event processing is asynchronous, so allow a short time for the worker to process the queue.

## Lab limitations

- NAT makes all VM logins appear to come from `10.0.2.2`, not their original client IP addresses.
- The lab contains one VM.
- Traffic and test events are generated manually.
- The current parsers cover Linux authentication and Nginx web access logs only.

## Firewall lab with UFW (reproduction guide)

Add a host-only adapter to the lab VM. Before enabling UFW, allow the ports
needed for SSH and web access:

```sh
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw enable
```

UFW's default logging level is rate limited, so a fast scan can produce fewer
log lines than packets. Set the logging level to high for the scan test, then
set it back to low afterwards:

```sh
sudo ufw logging high
sudo ufw logging low
```

Configure Fluent Bit with a tail input for `/var/log/ufw.log` and an HTTP
output to the GridWatch ingest API. Use a placeholder firewall source token in
the local configuration:

```ini
[INPUT]
    Name              tail
    Path              /var/log/ufw.log
    Tag               gridwatch.firewall
    Key               message
    DB                /var/lib/fluent-bit/ufw.db
    Read_from_Head    true

[FILTER]
    Name    record_modifier
    Match   gridwatch.firewall
    Record  host <VM_REAL_HOSTNAME>

[OUTPUT]
    Name                http
    Match               gridwatch.firewall
    Host                <GRIDWATCH_HOST>
    Port                8000
    URI                 /api/ingest/
    Format              json
    Header              Authorization Bearer <FIREWALL_SOURCE_TOKEN>
```

From the host, run a short PowerShell loop against the VM's host-only address
and ports 1000 through 1024:

```powershell
1..25 | ForEach-Object {
    Test-NetConnection -ComputerName <VM_HOST_ONLY_ADDRESS> -Port (1000 + $_) -InformationLevel Quiet
}
```

Check that FW-001 appears. The Fluent Bit host field must equal the VM's real
host name for cross-domain rules to link.

## Lab status

The lab VM produced the recorded evidence for the earlier phases. It was
unstable on the available hardware during Phase 5, so the Windows and firewall
results are synthetic scenarios replayed through the live pipeline.
