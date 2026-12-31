# Fixture Accounts — 120 valid credential pairs

`tests/fixture_server.py` accepts exactly the 120 pairs below.
The distribution mixes role-based, gaming-platform, Bangladeshi
phone and email usernames, matching the generator priority tiers.

| # | username | password | category |
|---|----------|----------|----------|
| 1 | `admin` | `Password123` | role |
| 2 | `test` | `Test123!` | role |
| 3 | `operator` | `Op3rator!` | role |
| 4 | `guest` | `Guest@2024` | role |
| 5 | `manager` | `LetMeIn2024` | role |
| 6 | `user` | `password` | role |
| 7 | `player` | `123456` | role |
| 8 | `agent` | `player123` | role |
| 9 | `member` | `qwerty` | role |
| 10 | `vip` | `welcome` | role |
| 11 | `tester` | `admin123` | role |
| 12 | `administrator` | `lucky123` | role |
| 13 | `root` | `password123` | role |
| 14 | `superuser` | `letmein` | role |
| 15 | `sysadmin` | `bangla` | role |
| 16 | `webmaster` | `dhaka` | role |
| 17 | `support` | `cricket123` | role |
| 18 | `info` | `bonus123` | role |
| 19 | `sales` | `bet123` | role |
| 20 | `marketing` | `win123` | role |
| 21 | `hr` | `casino123` | role |
| 22 | `finance` | `12345678` | role |
| 23 | `accounts` | `admin` | role |
| 24 | `billing` | `abc123` | role |
| 25 | `owner` | `111111` | role |
| 26 | `backup` | `password` | role |
| 27 | `demo` | `123456` | role |
| 28 | `staff` | `player123` | role |
| 29 | `service` | `qwerty` | role |
| 30 | `system` | `welcome` | role |
| 31 | `api` | `admin123` | role |
| 32 | `developer` | `lucky123` | role |
| 33 | `dev` | `password123` | role |
| 34 | `it` | `letmein` | role |
| 35 | `security` | `bangla` | role |
| 36 | `auditor` | `dhaka` | role |
| 37 | `moderator` | `cricket123` | role |
| 38 | `mod` | `bonus123` | role |
| 39 | `player0` | `bet123` | gaming |
| 40 | `user0` | `win123` | gaming |
| 41 | `gamer0` | `casino123` | gaming |
| 42 | `player1` | `12345678` | gaming |
| 43 | `user1` | `admin` | gaming |
| 44 | `gamer1` | `abc123` | gaming |
| 45 | `player2` | `111111` | gaming |
| 46 | `user2` | `password` | gaming |
| 47 | `gamer2` | `123456` | gaming |
| 48 | `player3` | `player123` | gaming |
| 49 | `user3` | `qwerty` | gaming |
| 50 | `gamer3` | `welcome` | gaming |
| 51 | `player4` | `admin123` | gaming |
| 52 | `user4` | `lucky123` | gaming |
| 53 | `gamer4` | `password123` | gaming |
| 54 | `player5` | `letmein` | gaming |
| 55 | `user5` | `bangla` | gaming |
| 56 | `gamer5` | `dhaka` | gaming |
| 57 | `player6` | `cricket123` | gaming |
| 58 | `user6` | `bonus123` | gaming |
| 59 | `gamer6` | `bet123` | gaming |
| 60 | `player7` | `win123` | gaming |
| 61 | `user7` | `casino123` | gaming |
| 62 | `gamer7` | `12345678` | gaming |
| 63 | `player8` | `admin` | gaming |
| 64 | `user8` | `abc123` | gaming |
| 65 | `gamer8` | `111111` | gaming |
| 66 | `player9` | `password` | gaming |
| 67 | `user9` | `123456` | gaming |
| 68 | `gamer9` | `player123` | gaming |
| 69 | `01312345678` | `qwerty` | phone |
| 70 | `+8801312345678` | `welcome` | phone |
| 71 | `8801312345678` | `admin123` | phone |
| 72 | `01311111111` | `lucky123` | phone |
| 73 | `+8801311111111` | `password123` | phone |
| 74 | `8801311111111` | `letmein` | phone |
| 75 | `01300000000` | `bangla` | phone |
| 76 | `+8801300000000` | `dhaka` | phone |
| 77 | `8801300000000` | `cricket123` | phone |
| 78 | `01399999999` | `bonus123` | phone |
| 79 | `+8801399999999` | `bet123` | phone |
| 80 | `8801399999999` | `win123` | phone |
| 81 | `01376543210` | `casino123` | phone |
| 82 | `+8801376543210` | `12345678` | phone |
| 83 | `8801376543210` | `admin` | phone |
| 84 | `01310000000` | `abc123` | phone |
| 85 | `+8801310000000` | `111111` | phone |
| 86 | `8801310000000` | `password` | phone |
| 87 | `01320000000` | `123456` | phone |
| 88 | `+8801320000000` | `player123` | phone |
| 89 | `8801320000000` | `qwerty` | phone |
| 90 | `01355555555` | `welcome` | phone |
| 91 | `+8801355555555` | `admin123` | phone |
| 92 | `8801355555555` | `lucky123` | phone |
| 93 | `admin@gmail.com` | `password123` | email |
| 94 | `admin@yahoo.com` | `letmein` | email |
| 95 | `admin@outlook.com` | `bangla` | email |
| 96 | `user@gmail.com` | `dhaka` | email |
| 97 | `user@yahoo.com` | `cricket123` | email |
| 98 | `user@outlook.com` | `bonus123` | email |
| 99 | `player@gmail.com` | `bet123` | email |
| 100 | `player@yahoo.com` | `win123` | email |
| 101 | `player@outlook.com` | `casino123` | email |
| 102 | `agent@gmail.com` | `12345678` | email |
| 103 | `agent@yahoo.com` | `admin` | email |
| 104 | `agent@outlook.com` | `abc123` | email |
| 105 | `member@gmail.com` | `111111` | email |
| 106 | `member@yahoo.com` | `password` | email |
| 107 | `member@outlook.com` | `123456` | email |
| 108 | `vip@gmail.com` | `player123` | email |
| 109 | `vip@yahoo.com` | `qwerty` | email |
| 110 | `vip@outlook.com` | `welcome` | email |
| 111 | `tester@gmail.com` | `admin123` | email |
| 112 | `tester@yahoo.com` | `lucky123` | email |
| 113 | `tester@outlook.com` | `password123` | email |
| 114 | `administrator@gmail.com` | `letmein` | email |
| 115 | `administrator@yahoo.com` | `bangla` | email |
| 116 | `administrator@outlook.com` | `dhaka` | email |
| 117 | `root@gmail.com` | `cricket123` | email |
| 118 | `root@yahoo.com` | `bonus123` | email |
| 119 | `root@outlook.com` | `bet123` | email |
| 120 | `superuser@gmail.com` | `win123` | email |

## Account categories

| category | count | examples |
|----------|-------|----------|
| role | 38 | `admin`, `test` |
| gaming | 30 | `player0`, `user0` |
| phone | 24 | `01312345678`, `+8801312345678` |
| email | 28 | `admin@gmail.com`, `admin@yahoo.com` |

## Response shapes

| condition | HTTP | body | classified as |
|-----------|------|------|---------------|
| valid pair | 200 | `{"status":"success","user":...,"token":"fixture-token-123"}` | SUCCESS |
| invalid pair | 401 | `{"status":"error","message":"Invalid credentials"}` | FAIL |
| username in `AMBIGUOUS_USERS` (`ambiguous_user`, `review_user`) | 200 | generic HTML `<h1>Please wait</h1>` | UNKNOWN |
| username `ratelimit` | 429 | `{"retry_after":0.2}` + `Retry-After: 1` | UNKNOWN (throttle path) |

## Reachability in the default run

The generator's priority rings put the first 121 usernames x the 41 top
passwords (4,961 combos) in the first ~5,000 tries. 115 of the 120 fixture
accounts fall inside that window; the 5 legacy pairs (`admin/Password123`,
`test/Test123!`, `operator/Op3rator!`, `guest/Guest@2024`, `manager/LetMeIn2024`)
sit outside it and are covered by dedicated unit tests instead.
