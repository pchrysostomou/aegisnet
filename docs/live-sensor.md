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

The sensor takes about 1 GB of memory. It can be the machine on which AegisNet runs, or another one.

## 2. Install the sensor

Is AegisNet on this machine as well? Then leave the first line out, and go into the folder in which it runs.

```bash
git clone https://github.com/pchrysostomou/aegisnet.git && cd aegisnet
sudo apt update && sudo apt install suricata
ip -br link                              # the name of the card to listen on, for example eth0
sudo nano /etc/suricata/suricata.yaml    # put that name in the first "interface:" under "af-packet:"
sudo install -m 755 tools/home_networks.py /usr/local/bin/aegisnet-home-networks
sudo aegisnet-home-networks --write      # writes into the same file which addresses are yours, IPv6 included
sudo sed -i '/^decoder:/,/^##/ s/enabled: true/enabled: false/' /etc/suricata/suricata.yaml    # see below
sudo sed -i 's/copytruncate/daily\n\tcreate/' /etc/logrotate.d/suricata    # begin a new file every day
sudo cp infra/sensor/aegisnet.rules infra/sensor/*.conf infra/sensor/update.yaml /etc/suricata/
sudo suricata-update                     # fetches the signatures, which takes a minute
sudo systemctl restart suricata
sudo cp infra/sensor/aegisnet-signatures.* /etc/systemd/system/
sudo systemctl enable --now aegisnet-signatures.timer    # and fetches new ones every day
tail -f /var/log/suricata/eve.json       # half a minute later, lines appear; Ctrl-C ends it
```

The line marked "see below" is about packets that carry another packet inside (Teredo, VXLAN and Geneve). As it comes,
Suricata opens them and believes the addresses it finds there, so a stranger could put words into the mouth of a machine
of yours. Leave that line out if your own traffic reaches the sensor like that, for example from the traffic mirror of a
cloud. Everything else in Suricata's configuration can stay as it came.

Four of AegisNet's six rules read the records of connections and of DNS. The other two need signatures:

- **D-006, known malware,** lives on the free ones of [Emerging Threats](https://community.emergingthreats.net),
  which change every day. They recognise a trojan by what it says and by the names it looks up. Nearly all of them look
  only at machines of yours, and `HOME_NET` in `suricata.yaml` says which those are. The sensor never acts on a
  signature: whatever one asks for, `modify.conf` leaves an alert of it.
- **D-002, failed logins,** needs [`aegisnet.rules`](../infra/sensor/aegisnet.rules). It covers SSH, FTP, Telnet,
  and web pages that ask for the password in the browser's own window. A page with a form of its own is not covered,
  and nothing inside HTTPS is.

**On a machine with little memory** you can do without Emerging Threats. Suricata then takes 65 MB instead of 900, and
D-006 then knows only the trial below. In place of the five commands from `sudo cp` to the timer:

```bash
sudo install -D -m 644 infra/sensor/aegisnet.rules /var/lib/suricata/rules/suricata.rules
sudo systemctl restart suricata
```

## 3. Send what it writes

On the machine where AegisNet runs, make a token for the sensor. Each sensor gets one of its own, valid for 90 days.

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
journalctl -fu aegisnet-sender           # "sent 143 records", once a minute; Ctrl-C ends it
```

The dashboard then shows the sensor above the queue. There it also says when the sensor has gone quiet, hears
nothing or loses packets, and when its token is about to end. Open that line once: it should count more than 50,000
signatures. Eight means that the daily ones did not arrive, unless you chose to do without them.
`sudo suricata-update` says why.

**Try it.** One name stands for malware here and for nothing anywhere else. Look it up on any computer that the sensor
should hear:

```bash
nslookup known-malware.aegisnet.test
```

The answer is an error, because nobody has that name. About a minute later a case opens, "Malware traffic from" that
computer, and says that it was a trial. Close the case as benign. The trial then stays quiet on that computer until
midnight UTC, and real malware does not.

If no case opens, one of two things is wrong. Either the sensor does not hear that computer, and section 1 says where it
has to stand. Or it does not know that the computer is yours, because its address is not in the line `HOME_NET` of
`/etc/suricata/suricata.yaml`. Then write the line yourself, without the remark at its end, and restart Suricata.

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

**Has that machine no screen?** The dashboard listens on `127.0.0.1` as well. On the computer you sit at, run this,
and open http://localhost:3000 there for as long as it runs:

```bash
ssh -L 3000:127.0.0.1:3000 you@192.168.1.20
```

## 4. Tell AegisNet which machines are yours

Five of the six rules need no list. D-005 compares a machine with its own past, so it judges only what is in
the inventory, and how much a machine matters raises or lowers the severity of its alerts. Write
`samples/assets/home.yml`, which Git leaves out:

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
02:00 UTC, and a machine is judged once 24 hours of its traffic are known. The computer has to be on at that hour, or
you [choose another one](#6-good-to-know).

**AegisNet knows a machine by its address.** Have your router give each device the same one every time. Its settings
call that a reservation or a static lease. Over IPv6 most devices take a new address every day, and AegisNet takes
each of those for another machine.

**Does your network have public addresses?** It does with IPv6, and a rented server has nothing else. AegisNet cannot
tell yours from a stranger's. Until it knows them, a disk in the house that is reached over IPv6 looks like a server on
the internet, and D-006 names whoever knocks at your server from outside. On the sensor, `aegisnet-home-networks --public`
prints them. Put them into `HOME_NETWORKS` in `.env` and run `make up`.

## 5. What to expect

**The first alerts are not attacks.** Televisions, cameras and phones call their makers on a timer, and to D-004
that looks like a program that calls home. In [recordings of a house](evaluation.md#the-rules-with-the-guides-sensor-and-its-signatures-2026-12-28)
with about twenty such devices it raises 11 to 15 such alerts a day. Most of them are marked critical: the severity
says how clear the rhythm is and how much the machine matters, not who is at the other end.

Open the case and its alert. They say which device calls, what the address is called and when the device first
called it. If you know the service, close the case as benign and tick "Expected from now on": D-004 then opens no
case for it again. Whoever had done that every evening in those recordings would have had 15 alerts to look at on
the first day and twelve in the seven days after it.

**While your line is down,** D-001 may call a machine in use a scanner. It looks for doors that stay shut, and then
all of them do.

**No alert does not mean that nothing is wrong.** On recordings of 54 infected computers the rules named 34.

**An alert comes a minute or two after the traffic.** Suricata writes a connection down a minute after it is over.
One that has no end, as with UDP, it writes down after five silent minutes, and a TCP connection that nobody ends
after ten. Then the sender looks once a minute. The pattern has to be complete as well, and for D-004 that is ten
calls within one hour of the clock. Malware that a signature knows is quicker. One match is enough, and Suricata writes
it down at once, or a minute after a short connection is over.

## 6. Good to know

- **D-006 named the wrong machine?** If it is your name server, the server's own log says who asked. It is named
  beside them when it is asked over IPv6 and asks on over IPv4, because to AegisNet that is two machines. If a signature
  is wrong, put its number, which the alert shows, into `/etc/suricata/disable.conf` and run `sudo suricata-update`.
- **"In what it answered somebody outside"** is about a machine that strangers can reach, a web server for instance. A
  back door answers whoever calls it, and so does a page that shows what somebody has searched for. The server's own log
  says what the caller had asked for.
- **New signatures come every day,** soon after midnight, or within half an hour after the computer is back if it was
  off or asleep then. Suricata goes on listening while it reads them. If they stop coming, the last ones stay in force
  and the dashboard goes on counting them, so it cannot tell you. Look once a month: `systemctl --failed` on the sensor
  should not name `aegisnet-signatures`. If it does, `journalctl -u aegisnet-signatures` says why. The same job writes
  `HOME_NET` anew, because a provider may change the IPv6 prefix of a house. `HOME_NETWORKS` you would have to change
  yourself.
- **A newer version for the sensor** leaves two files alone that are yours, `/etc/suricata/disable.conf` and the one with
  the token. The commands of sections 2 and 3 would write both anew, so use these, in the folder of the clone:

  ```bash
  git pull
  sudo cp infra/sensor/aegisnet.rules infra/sensor/modify.conf infra/sensor/update.yaml /etc/suricata/
  sudo install -m 755 tools/home_networks.py /usr/local/bin/aegisnet-home-networks
  sudo install -m 755 tools/send_events.py /usr/local/bin/aegisnet-sender
  sudo cp infra/sensor/*.service infra/sensor/*.timer /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl try-restart aegisnet-tunnel aegisnet-sender
  sudo systemctl start aegisnet-signatures    # without Emerging Threats: the two commands of section 2 for that
  ```

  If AegisNet runs in that folder too, `git pull` has brought its new version as well, and `make build`, `make up` and
  `make migrate` follow.

- **AegisNet may be away, and so may the sender.** It writes down in `/var/lib/aegisnet-sender` how far it got and
  goes on from there, through every file that Suricata's rotation put away in the meantime. That keeps them for two
  weeks. After a longer time away, `journalctl -u aegisnet-sender` says since when something may be lost.
- **Is the computer with AegisNet off or asleep at night?** AegisNet goes on by itself as soon as Docker runs again.
  Two things, though, happen once a day and are not made up for: at 02:00 UTC the averages, without which D-005 stays
  silent, and at 03:00 UTC the deletion of old events. Put hours at which the computer is on into
  `BASELINE_RECOMPUTE_HOUR` and `RETENTION_HOUR` in `.env`, in UTC as well, and run `make up`.
- **Older days can be sent by hand.** AegisNet skips what it already has, so sending a file twice does no harm.

  ```bash
  sudo sh -c 'set -a; . /etc/aegisnet-sender.env; aegisnet-sender /var/log/suricata/eve.json.2.gz --label "$(hostname)" --once'
  ```

- **The token runs out after 90 days,** and the dashboard says so two weeks before. `make renew-service-token
  NAME=sensor-1` gives the sensor a new one, and the old one ends at that moment. Put it into
  `/etc/aegisnet-sender.env` and run `sudo systemctl restart aegisnet-sender`. What was seen in between is sent then.
  With `TTL_DAYS=365` a token lasts for a year.
- **If somebody else had the sensor in their hands,** take its rights away on the machine where AegisNet runs:
  `make service-tokens` shows the `id` of its token, `make revoke-service-token ID=<id>` ends it, and the tunnel ends
  with its line in `~/.ssh/authorized_keys`. The name of a token that was ended stays taken, so the next one needs
  another.
- **It takes space.** Twenty devices write about 135,000 records a day: 175 MB of log, of which Suricata's own
  rotation keeps two weeks compressed, and 230 MB in the database. With `RETENTION_ENABLED=true` in `.env`, and
  `make up` after it, events are deleted after 90 days, except those that an alert points at. Without it nothing is
  ever deleted. What AegisNet's own programs print is cut by itself, at 100 MB for each of the six. Should the disk
  ever be full, what was sent waits and is stored once there is room again.
- **It has a limit.** An hour with more than 200,000 records is not examined, and the queue says so. One sensor may
  hand over 200 MiB an hour. This is meant for a house or a small office.
- **Stop it with `make compose-down`.** `make down` deletes the database as well.

These steps were followed one by one on clean machines. The system then ran by itself for a working day on recorded
traffic that was played back live ([the rehearsal](evaluation.md#a-rehearsal-of-a-live-network-2026-12-27)), and named
two computers with real ransomware within two minutes of their first step
([evaluation](evaluation.md#ransomware-on-the-wire-2026-12-28)). Nobody has yet written down how it does on a network of
their own.
