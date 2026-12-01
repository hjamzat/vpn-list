# vpn-list

Списки для политики VPN на роутерах GL.iNet
(VPN → Policy → «Based on the Target Domain or IP» и «Exclude …»).
Собираются каждый день в 04:00 UTC и после изменения рецептов.

| Файл | Режим на роутере | Что внутри |
|---|---|---|
| [`list.txt`](https://raw.githubusercontent.com/hjamzat/vpn-list/main/list.txt) | через туннель **только** эти адреса | заблокированные в РФ и недоступные из РФ сервисы |
| [`direct.txt`](https://raw.githubusercontent.com/hjamzat/vpn-list/main/direct.txt) | через туннель **всё, кроме** этих адресов | российские сервисы, белые списки, подсети РФ |

## Как поменять

Правятся только рецепты: `recipes/tunnel.txt` → `list.txt`, `recipes/direct.txt` → `direct.txt`.
Одна строка — один источник, домен или подсеть; `-` в начале исключает.

```
itdog:Services/roblox      # список сервиса из itdoginfo/allow-domains
v2fly:perplexity           # тег geosite из v2fly/domain-list-community
geoip:ru                   # страна из Loyalsoldier/geoip (только IPv4)
url:https://…/list.txt     # любой простой список
example.com                # свой домен (вместе с поддоменами)
4.207.247.0/24             # своя подсеть
-zendesk.com               # исключить
```

Домен в списке GL.iNet захватывает все поддомены, поэтому исключить поддомен
у включённого родителя нельзя: сборка об этом предупреждает.

## Защита

- Источник не скачался или пустой: сборка падает, на роутере остаётся прежний список.
- Список сократился больше чем на 15%: публикация отменяется
  (запустить вручную с `allow_shrink`, если так и задумано).
- В сообщении коммита видно, что добавилось и что пропало.

Локально: `python3 build.py`.
