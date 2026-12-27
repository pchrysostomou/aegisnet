# AegisNet on your own network

AegisNet does not listen to a network itself. A sensor, [Suricata](https://suricata.io), listens and writes
what it sees to a file, and `tools/send_events.py` hands that file to AegisNet once a minute. From then on the
cases open by themselves.

The commands are for Ubuntu 24.04 and the Suricata of its own package, and were tried there one by one. AegisNet
itself has to be running already: the [quickstart](../README.md#quickstart), without `make demo-scenario`.

> **Only on a network that is yours, or whose owner agreed.** A sensor sees who talks to whom, which names
> are looked up and which pages are opened without encryption.

## 1. Choose what to watch

A sensor sees what passes through its network card and nothing else.

| To watch | Run Suricata on |
|---|---|
| one Linux machine | that machine |
| every device in a house or an office | the router, if it runs Linux, or a machine on the mirror port of the switch |

On ordinary Wi-Fi, or on a switch without a mirror port, a machine hears only its own traffic.

## 2. Install the sensor

```bash
git clone https://github.com/pchrysostomou/aegisnet.git && cd aegisnet
sudo apt install suricata
ip -br link                              # the name of the card to listen on, for example eth0
sudo nano /etc/suricata/suricata.yaml    # put that name in the first "interface:" under "af-packet:"
sudo install -D -m 644 infra/sensor/aegisnet.rules /var/lib/suricata/rules/suricata.rules
sudo sed -i 's/copytruncate/daily\n\tcreate/' /etc/logrotate.d/suricata    # begin a new file every day
sudo systemctl restart suricata
tail -f /var/log/suricata/eve.json       # lines appear when something uses the network
```

Everything else in Suricata's configuration can stay as it came. Four of AegisNet's five rules read the records
of the connections themselves. The fifth, D-002, needs to be told when a login failed, and that is what
[`aegisnet.rules`](../infra/sensor/aegisnet.rules) is for: Suricata's package brings no signatures of its own.
The file covers SSH, FTP, Telnet, and web pages that ask for the password in the browser's own window. A page with
a form of its own is not covered, and nothing inside HTTPS is. If you already keep signatures up to date with
`suricata-update`, give it this file with `--local` instead.

## 3. Send what it writes

On the machine where AegisNet runs, make a token for the sensor. It is valid for 90 days.

```bash
make create-service-token NAME=sensor-1
```

On the machine with the sensor, in the same clone:

```bash
sudo install -m 755 tools/send_events.py /usr/local/bin/aegisnet-sender
sudo cp infra/sensor/*.service /etc/systemd/system/
sudo install -m 600 /dev/null /etc/aegisnet-sender.env
sudo nano /etc/aegisnet-sender.env       # one line: AEGISNET_INGEST_TOKEN=<token>
sudo systemctl enable --now aegisnet-sender
journalctl -fu aegisnet-sender           # "sent 143 records", once a minute
```

**Is AegisNet on another machine?** Its port listens on `127.0.0.1` only, and should stay that way. An SSH
tunnel brings it to the sensor. The other machine needs an SSH server for that (`sudo apt install openssh-server`).

```bash
sudo ssh-keygen -t ed25519               # leave the passphrase empty: the tunnel has to open by itself
sudo ssh-copy-id you@192.168.1.20        # your account on the machine where AegisNet runs
echo AEGISNET_MACHINE=you@192.168.1.20 | sudo tee -a /etc/aegisnet-sender.env
sudo systemctl enable --now aegisnet-tunnel
```

Then give the new key less to do. In `~/.ssh/authorized_keys` on that machine, put this in front of it, on the
same line and with a space between:

```
restrict,port-forwarding,permitopen="127.0.0.1:8000",permitlisten="127.0.0.1:1",command="/usr/sbin/nologin"
```

That leaves one thing which no option there forbids: the key could still put a socket among your files. Switch that
off for the whole machine:

```bash
echo 'AllowStreamLocalForwarding no' | sudo tee /etc/ssh/sshd_config.d/aegisnet.conf
sudo systemctl restart ssh
```

Whoever takes the sensor over then finds a key that reaches AegisNet's port, and opens no shell, no file and no
other port.

## 4. Tell AegisNet which machines are yours

Four of the five rules need no list. D-005 compares a machine with its own past, so it judges only what is in
the inventory, and how much a machine matters raises or lowers the severity of its alerts. Write
`samples/assets/home.yml`:

```yaml
assets:
  - hostname: my-laptop
    environment: lab
    criticality: 4                       # 1 to 5: how much it matters
    networks:
      - {cidr: 192.168.1.23/32, is_primary: true}
```

and run `make seed SEED=home`, again whenever you change the file. A machine that you take out of the file stays in
the inventory until another one is given its address. The averages that D-005 needs are worked out every night at
02:00 UTC, and a machine is judged once 24 hours of its traffic are known.

## 5. What to expect

**The first alerts are not attacks.** Televisions, cameras and phones call their makers on a timer, and to D-004
that looks like a program that calls home. In [recordings of a house](evaluation.md#the-rules-on-recordings-read-by-our-own-sensor-2026-12-27)
with about twenty such devices it raises 14 to 19 alerts a day, all of this kind. Most of them are marked critical:
the severity says how clear the rhythm is and how much the machine matters, not who is at the other end.

For each one, open the case and look at the device and at the address it calls. If you know the service, close
the case as benign and add the address to this line of `.env`, on the machine where AegisNet runs. Add its network
instead when the service uses several addresses:

```bash
BEACON_ALLOWED_DESTINATIONS=52.193.63.0/24,15.72.255.4
```

`make up` puts it into force. In those recordings, whoever had done that every evening would have had 18 alerts to
look at on the first day and about three on each day after it.

**While your line is down,** D-001 may call a machine in use a scanner. It looks for doors that stay shut, and then
all of them do.

**No alert does not mean that nothing is wrong.** On recordings of 54 infected computers the rules named 26.

**An alert comes a minute or two after the traffic.** Suricata writes a connection down a minute after it is over.
One that has no end, as with UDP, it writes down after five silent minutes, and a TCP connection that nobody ends
after ten. Then the sender looks once a minute. The pattern has to be complete as well, and for D-004 that is ten
calls within one hour of the clock.

## 6. Good to know

- **AegisNet may be away, and so may the sender.** It writes down in `/var/lib/aegisnet-sender` how far it got and
  goes on from there, through every file that Suricata's rotation put away in the meantime. That keeps them for two
  weeks.
- **Older days can be sent by hand.** AegisNet skips what it already has, so sending a file twice does no harm.

  ```bash
  sudo sh -c 'set -a; . /etc/aegisnet-sender.env; aegisnet-sender /var/log/suricata/eve.json.2.gz --label "$(hostname)" --once'
  ```

- **The token runs out after 90 days.** The sender then says `AegisNet answered 401`. Make a new one, put it into
  `/etc/aegisnet-sender.env` and run `sudo systemctl restart aegisnet-sender`. What was seen in between is sent then.
- **If somebody else had the sensor in their hands,** take its rights away on the machine where AegisNet runs:
  `make service-tokens` shows the `id` of its token, `make revoke-service-token ID=<id>` ends it, and the tunnel ends
  with its line in `~/.ssh/authorized_keys`.
- **It takes space.** Twenty devices wrote about 125,000 records a day: 75 MB of log, of which Suricata's own
  rotation keeps two weeks compressed, and 180 MB in the database. `RETENTION_ENABLED=true` in `.env` deletes
  events after 90 days, every night. Without it nothing is ever deleted. Should the disk ever be full, what was
  sent waits and is stored once there is room again.
- **It has a limit.** An hour with more than 200,000 records is not examined, and one sensor may hand over 200 MiB
  an hour. This is meant for a house or a small office.
- **Stop it with `make compose-down`.** `make down` deletes the database as well.

These steps were followed one by one on two machines, and the system then ran by itself for a working day on
recorded traffic that was played back live ([the rehearsal](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)).
Nobody has yet written down how it does on a network of their own.
