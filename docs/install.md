# Install Bunzzle Engine

These steps install the engine on one Debian or Ubuntu server and send a first signed email.

You need:

- Linux with systemd and `io_uring`
- outbound port 25, and reverse DNS for the sending address that matches the server's name
- a TLS certificate for the server's name
- a DNS resolver on the server or its network
- a domain to send from

## 1. Build

Install [Rust](https://rustup.rs) and a C compiler, then build the engine from this repository.

```sh
sudo apt install gcc libc6-dev ca-certificates
cargo build --release --locked -p bunzzle
sudo install -m 0755 target/release/bunzzle /usr/local/bin/bunzzle
```

On a server that already runs the engine, [never install an older version](#never-go-back-to-an-older-version).

## 2. Users and directories

The engine and its key server run as two different users, so neither can read the other's files.

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin bunzzle
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin bunzzle-keys
sudo install -d -m 0755 /etc/bunzzle
sudo install -d -m 0700 -o bunzzle -g bunzzle /var/lib/bunzzle /var/lib/bunzzle/backup
sudo install -d -m 0700 -o bunzzle-keys -g bunzzle-keys /var/lib/bunzzle-keys
```

## 3. Configure

```sh
sudo install -m 0644 install/bunzzle.toml /etc/bunzzle/bunzzle.toml
sudo install -m 0644 install/*.service install/*.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

Edit `/etc/bunzzle/bunzzle.toml`:

- `name` in `[node]`: the full host name of the server.
- `servers` in `[dns]`: the address of your DNS resolver.

Install the certificate and its private key. Replace `fullchain.pem` and `privkey.pem` with your files.

```sh
sudo install -m 0644 fullchain.pem /etc/bunzzle/tls.pem
sudo install -m 0400 -o bunzzle -g bunzzle privkey.pem /etc/bunzzle/tls.key
```

## 4. Create the keys and the data file

```sh
sudo prlimit --memlock=unlimited sudo -u bunzzle-keys bunzzle keys init /var/lib/bunzzle-keys
sudo -u bunzzle bunzzle store create /etc/bunzzle/bunzzle.toml 20GiB
```

The data file takes its full size at once, and the size cannot change later. If the size is too small for the number of CPU cores, the command names the smallest size that works.

Stored mail cannot be opened without `/var/lib/bunzzle-keys`. Keep that directory out of snapshots and versioned backups: an old copy of the keys can open mail that was deleted.

## 5. Start

```sh
sudo systemctl enable --now bunzzle-keys bunzzle
sudo bunzzle admin /etc/bunzzle/bunzzle.toml status
```

If a service does not start, `journalctl -u bunzzle -u bunzzle-keys` shows why.

## 6. Add a sender

Set the addresses that send mail, then create a tenant and its access key. Replace `203.0.113.10` with an address of the server.

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml pool set 1 203.0.113.10=1
sudo bunzzle admin /etc/bunzzle/bunzzle.toml tenant create 1 1
sudo bunzzle admin /etc/bunzzle/bunzzle.toml key create 1 smtp,api
```

The last command prints the key's secret once. Store it safely.

Add your domain:

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml domain add 1 example.org
```

The command prints two DNS records with the public signing keys. Publish both, then verify the domain:

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml domain verify 1 example.org
```

## 7. Send

Replace `SECRET` with the key's secret, and use your own addresses.

With JSON:

```sh
curl http://127.0.0.1:8080/v1/messages \
  -H 'Authorization: Bearer SECRET' \
  -H 'Content-Type: application/json' \
  -d '{"from":"ann@example.org","to":"bob@example.com","subject":"Hello","text":"First message"}'
```

With SMTP, use port 587 with STARTTLS. The password is the secret, and the user name can be any text.

The JSON reply holds the message id. Follow the delivery with it:

```sh
curl http://127.0.0.1:8080/v1/messages/ID -H 'Authorization: Bearer SECRET'
```

## 8. Back up

A backup holds the settings and the keys, never mail. A `250` or `2xx` reply means that the message is stored on this server. It does not mean that the message survives the loss of the disk: without the data file or `/var/lib/bunzzle-keys`, all waiting mail is lost. In production, keep `/var/lib/bunzzle` and `/var/lib/bunzzle-keys` on mirrored storage.

Create the recovery code:

```sh
sudo prlimit --memlock=unlimited sudo -u bunzzle-keys bunzzle keys recovery /var/lib/bunzzle-keys
```

The command shows the code once and asks you to type it again. Keep it in two safe places, not on this server. The server does not store it, and nobody can open a backup without it.

Make the first backup, then start the timer that makes one every hour:

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml backup
sudo systemctl enable --now bunzzle-backup.timer
```

The engine writes two encrypted files to `/var/lib/bunzzle/backup`. A new file replaces the old one:

| File | Holds | Written |
|---|---|---|
| `backup` | Tenants, pools, domains, signing keys, hashes of access keys, webhooks, suppressed addresses and tenant keys | By the `backup` command |
| `records` | The deleted tenants and the access keys that still exist | By the `backup` command, and after each `tenant delete` and `key revoke` |

The rest is your job. The engine does not know your copies, so it cannot do or check any of this:

- Copy both files to another machine after every backup. On the same disk they do not help.
- Copy them again right after `tenant delete` and `key revoke`. Older copies do not show the change.
- Remove copies after at most 30 days. Until then, the recovery code opens the settings and suppressed addresses of tenants that you deleted later.
- Look at `status`. It shows when both files were last written. `systemctl status bunzzle-backup` shows why a backup failed.

When `tenant delete` or `key revoke` prints a warning about the recovery records, solve the problem it names and run `backup`. Also run `backup` when one of them ends with a connection error: the change can be stored without being in the records.

To replace the recovery code, run `bunzzle keys recovery` again and make a new backup at once. Older copies open only with the older code, so keep that code as long as you keep them. If somebody else has both a copy and its code, [replace every key](#replace-every-key).

## Receive bounces and complaints

This part is optional. Some servers accept a message first and send a bounce later, or send a complaint when a person marks the message as spam. Without this part, bounces go to the sender's own address and the engine does not see them.

When bounces are on for a domain, each message gets its own return address below `bounce.<domain>`. The engine reads the reports that arrive there, finds the tenant and the recipient, and stores a `bounced` or `complained` event. `GET /v1/events` and webhooks show the event.

You need inbound port 25, and no other mail server on that port.

**Once for the server.** Publish these records. Replace `mx1.example.net` with the `name` in `[node]`:

```
mx1.example.net. IN A 203.0.113.10
mx1.example.net. IN MX 10 mx1.example.net.
mx1.example.net. IN TXT "v=spf1 ip4:203.0.113.10 -all"
```

- The first record holds the public address of this server. For IPv6, use an `AAAA` record. The engine checks only that an address exists. If it belongs to another server, all reports are lost.
- The name must have no other MX record.
- The last record is the only SPF record of the name. It must list every address that `pool list` shows. The engine does not compare them. When one is missing, receivers can refuse the mail.

Add a second listener to `/etc/bunzzle/bunzzle.toml`, then run `sudo systemctl restart bunzzle`:

```toml
[[listen]]
address = "0.0.0.0:25"
mx = true
```

This listener accepts only return addresses that the engine made. It refuses all other mail, so do not use the server's name for normal mailboxes.

**For each domain.** Publish one record, then turn bounces on:

```
bounce.example.org. IN CNAME mx1.example.net.
```

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml domain bounces 1 example.org on
```

The command refuses a domain that is not verified and a server without the listener. It checks the DNS records and prints what is missing. The engine does not check them again later. `domain list 1` shows `bounces on`.

To stop, use `off`. New deliveries then use the sender's own address again. Bounces for mail that was already sent still count, so keep the records and the listener for 7 more days.

| Report | Event | Address blocked |
|---|---|---|
| Bounce with status 5.1.1, 5.1.6, 5.1.10 or 5.2.1 | `bounced` | Yes |
| Bounce with another 5.x.x status | `bounced` | No |
| Complaint of type `abuse` that names the recipient | `complained` | Yes |
| Complaint of type `abuse` that does not name the recipient | `complained` | No |
| Bounce or complaint that names another address, for example a member of a mailing list | `bounced` or `complained` | No |
| Delay, status that starts with 4, another type of complaint, automatic reply or plain text | None | No |

An address is blocked only for the tenant that sent the message. `suppression list 1` shows it, and `suppression remove` allows it again.

Limits:

- **Mail sent with SMTP keeps its own sender address.** Later bounces go to that address, not to the engine. The engine sends no bounce message either: when it gives up on a message, only the event and the webhook show it.
- **Most complaints do not arrive.** Many mailbox providers send them only to one fixed address that you register with them. The engine has no such address yet. It counts only the complaints that a provider sends to the return address, and many of these do not name the recipient.
- **Several recipients in one delivery:** when one message goes to several recipients of the same mail server at once, reports block no address, and only a report that names a recipient of the message gives an event. Send one message per recipient to avoid this.
- **About 7 days:** the engine drops reports for older deliveries.

## Restore after a loss

When the data file or `/var/lib/bunzzle-keys` is lost or damaged, build both again from the backup. One cannot be repaired without the other. A restore never changes an existing data file or existing keys.

If only the server is lost and both can still be read, do not restore. Copy both once to the new server, with the services stopped, and never start the old server again. Waiting mail is then kept.

| Data | After the restore |
|---|---|
| Tenants | As in the backup, but suspended until you resume them |
| Tenants deleted before the last `records` file | Stay deleted |
| Access keys | Disabled, make new ones |
| Webhooks | Paused, with a new `id` and without a secret |
| Pools, domains and signing keys | As in the backup, so the DNS records stay valid |
| Bounces and complaints | Off for every domain until you turn them on again |
| Suppressed addresses | Blocked as in the backup |
| Waiting mail, events, search and idempotency keys | Lost |
| Every setting changed after the backup | Lost |

Make sure that the old server cannot start again: two servers with the same `id` must never run.

- **New server:** do steps 1 to 3 with the same `id` in `[node]`. Leave out step 4.
- **Same server:** stop both services and move the old files away:

```sh
sudo systemctl stop bunzzle bunzzle-keys
sudo mv /var/lib/bunzzle/store /var/lib/bunzzle/store.old
sudo mv /var/lib/bunzzle-keys /var/lib/bunzzle-keys.old
sudo install -d -m 0700 -o bunzzle-keys -g bunzzle-keys /var/lib/bunzzle-keys
```

Copy the newest `backup` and the newest `records` into one directory, for example `/root/bunzzle-backup`. See what a restore would do. This changes nothing:

```sh
sudo bunzzle restore preview /root/bunzzle-backup
```

Check the three times at the top. The restore knows only the deletions and revocations that happened before the time of `records`. The clock of the server must be right. Then restore with the size of the new data file:

```sh
sudo bunzzle restore run /etc/bunzzle/bunzzle.toml 20GiB /var/lib/bunzzle-keys /root/bunzzle-backup
```

If the restore is interrupted, run the same command again. The services do not start from an unfinished restore. After a stop in the last step, the command tells you to move the new data file away first, or that the restore is already complete. The recovery code of the backup stays in use. If you replaced that code later, run `keys recovery` again before the next backup.

On a server with other addresses, change `[[listen]]` before the start. Start the services as in step 5. Then:

1. Delete the tenants that you deleted after the time of `records`.
2. If the addresses changed, run `pool set` with the new ones, and update reverse DNS, SPF and the address records of the server's name.
3. For each tenant that the report shows as `active`, run `tenant resume` and make new access keys with `key create`. Leave out the tenants that you suspended after the time of `backup`.
4. Ask each tenant to set up its webhooks again. `GET /v1/webhooks` shows the new `id`, and `POST /v1/webhooks/{id}/rotate` gives a new secret. When the receiver knows this secret, `PATCH /v1/webhooks/{id}` with `{"enabled":true}` turns the webhook on. The engine never uses an earlier secret again.
5. For each domain that the report shows with `bounces off`, run [`domain bounces`](#receive-bounces-and-complaints) with `on`. The command cannot see whether the server's name already points to the new server, so check that first. Late reports for mail from before the loss are dropped.
6. Run `backup` and start the timer as in step 8.
7. Destroy the old data file and the old keys when you do not need them any more. Together they still open the old mail.

**Without `records`.** The restore refuses to start when `records` is missing, damaged or older than `backup`. Look for a newer copy first. If there is none, add `without-records` at the end of both commands. A tenant that was deleted after the backup then comes back suspended, with its settings and signing keys, so delete it again.

**Planned move.** Waiting mail is not in the backup. Stop sending, wait until `queue list` shows no waiting mail, run `backup`, and stop both services before you copy the two files. Every tenant then needs new access keys and webhook secrets too. To keep them, copy both directories instead, as described at the top of this section.

Never start from an old copy of `/var/lib/bunzzle` or `/var/lib/bunzzle-keys` after the server went on without it. Deleted tenants and revoked keys would return, and mail could be sent twice.

## Replace every key

Do this when somebody else may have `/var/lib/bunzzle-keys`, an old disk of the server, or a backup with its recovery code:

- **Access keys:** make new ones with `key create`, then run `key revoke` for the old ones.
- **Webhook secrets and signing keys:** these need a new tenant. `rotate` is not enough here, because somebody with the old keys can calculate the next secret, and no command replaces the signing keys of a domain. Create a new tenant, add the domain and the webhooks to it, and publish its new DNS records. Then delete the old tenant and remove the old DNS records.
- **Recovery code:** run `keys recovery` again, then `backup`.

## Never go back to an older version

When a version of `bunzzle` has run on a server, never start an older one with the same data file and keys. The older version does not always refuse to start. It can open an older copy of the keys and overwrite the newer file. The keys of tenants that you created later are then gone from the server, and nobody can open their mail any more.

## Renew the certificate

Install the new files as in step 3, then load them without a restart:

```sh
sudo systemctl reload bunzzle
```

## Limit the queue

Mail that waits for delivery uses memory. When the queue reaches its limit, `bunzzle` refuses new mail and asks the sender to try again later. Accepted mail stays in the queue and is delivered. The default limit is 1 GiB. Change it in `/etc/bunzzle/bunzzle.toml` and restart the service:

```toml
[queue]
memory = "2GiB"
```

Each message counts as 2,000 bytes plus 3,000 bytes for each recipient. The size of the message does not matter, because its content is on the disk. A message counts until it is finished for all its recipients. 1 GiB holds about 214,000 messages with one recipient each.

The limit is for the queue, not for the whole process. Leave memory for connections, open deliveries and the data file:

- The engine keeps recent changes to the data file in memory, up to about 250 MB.
- Many deliveries at the same time to many different domains need the most memory, for example after a restart with a long queue. Plan 400 MB for each CPU core of the engine, in addition to the limit.

If you set a limit below what is waiting, no mail is lost. New mail is refused until enough mail has left.

At the start, `bunzzle` first loads all waiting mail. Until this is done, it accepts and delivers nothing. The default time limit is 60 seconds. This is enough for a full queue with the default limit on a normal disk. Give it more time if you raise the queue limit, or if the disk does fewer than 3,000 reads each second. Set it in the `[node]` table:

```toml
boot_deadline = "10m"
```

When the time is too short, `journalctl -u bunzzle` shows `boot deadline passed`, and systemd starts the service again. No mail is lost. The next try is often faster, because the system still has a part of the data in memory.

All tenants use the queue together. A tenant can use at most four times the memory that is still free:

- One tenant alone can fill 80% of the queue.
- A second tenant that comes later gets 16% at first. It gets more as mail of the first tenant leaves.
- Tenants that fill the queue at the same time and at the same speed get the same share. A faster tenant gets more.

The engine shares open deliveries and the memory for uploads in the same way, on each CPU core. So one tenant with many slow receivers, or with large or slow uploads, leaves room for the others. An upload uses memory for the part that has arrived, not for the size that the sender announced. When other uploads use the memory in the meantime, `bunzzle` can refuse a large upload that has already started. The sender then gets `429` or `503` and must send the message again.

Every message is signed before it leaves. When many messages wait for this, the tenants take turns, so a small tenant does not wait behind a large one. The metric `bunzzle_signing_waiting` shows how many messages wait. If it stays high, the server needs more CPU cores.

When many messages wait for a connection to the same receiver, the tenants take turns too, on each CPU core. If you limit the new connections to a receiver, an open connection stays with its domain as long as mail for this domain waits.

When several large tenants fill the queue one after another, little room is left for others. To keep room, give a large tenant its own limit of waiting recipients when you create it, for example `tenant create 2 1 queued=50000`.

A refused sender sees `451` over SMTP. Over HTTP it sees `429` when the tenant is over its share, or `503` when the queue or the memory for uploads is full. The metrics `bunzzle_queue_memory_bytes`, `bunzzle_queue_memory_limit_bytes`, `bunzzle_queue_over_share_total` and `bunzzle_queue_full_total` show the use and the refusals. For uploads, see `bunzzle_guard_over_share_total` and `bunzzle_guard_memory_limit_total`.

## Delete a tenant

Suspend the tenant, then delete it. Name one of its domains. A wrong tenant number is then refused, unless that tenant has the same domain:

```sh
sudo bunzzle admin /etc/bunzzle/bunzzle.toml tenant suspend 1
sudo bunzzle admin /etc/bunzzle/bunzzle.toml tenant delete 1 domain example.org
```

For a tenant without domains, use `tenant delete 1 without-domains`.

A deletion cannot be undone:

- Queued mail is dropped without a bounce or a webhook call.
- A message whose end was not sent yet is cut, so the receiver discards it. A message or webhook call that was sent completely cannot be taken back.
- The access keys, domains and webhooks of the tenant are removed.
- The tenant number can never be used again.

`tenant list` shows the state:

| State | Meaning |
|---|---|
| `deleting` | The deletion runs, also after a restart. A CPU core can still open mail of the tenant or finish a delivery. |
| `deleted` | The keys are destroyed, the queue is empty, and the engine cannot open mail of the tenant any more. |

When a deletion takes long, `journalctl -u bunzzle` shows what it waits for.

Deleted means unreadable, not erased:

- The encrypted mail stays in the data file until its space is used again. There is no time limit for that.
- Some data next to the mail is not encrypted:
  - tenant, queue and message numbers, and the limits and settings of the tenant
  - message sizes, recipient counts, times, delivery attempts and the result of each delivery
  - how far each webhook has read the events, and how many events it lost
  - the reason and time of a suppression
  - hashes of access keys, idempotency keys, API requests, recipient addresses and recipient domains
- The tenant's entry in `tenant list`, the audit file of the key server and the service log are kept. The log can contain sender domains.
- Backups from before the deletion hold the settings, signing keys and suppressed addresses of the tenant. The next `backup` run replaces the file on this server. Your copies keep them until you remove the copies. A backup holds no mail and cannot open it.
- An old copy of `/var/lib/bunzzle-keys` can still open the old mail. Overwritten keys can also survive in file system snapshots and in unused blocks of an SSD.
- If you go back to an old copy of both the data file and `/var/lib/bunzzle-keys`, the tenant returns and its old queue can be sent again.

## Permissions

| Service | User | Allowed |
|---|---|---|
| `bunzzle` | `bunzzle` | Bind ports below 1024, write to `/var/lib/bunzzle` and `/run/bunzzle` |
| `bunzzle-keys` | `bunzzle-keys` | Lock memory, write to `/var/lib/bunzzle-keys` and `/run/bunzzle-keys`, no network |

To keep the data file in another directory, allow it for the service with `sudo systemctl edit bunzzle`:

```ini
[Service]
ReadWritePaths=/srv/bunzzle
```
