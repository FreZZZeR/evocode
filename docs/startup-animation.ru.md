# Кастомная заставка запуска NBT EVO

> **Язык:** Русский · [English](startup-animation.md)

Рецепт для слота M на NBT EVO ID6 с прошивкой `NBTevo_N18032I`
(`006_016_002`) и экраном 1280×480. На машине проверены шестисекундный AVI
и соответствующий PNG. Для другой прошивки или экрана сначала определите
активный слот и проверьте параметры исходных файлов.

## Подготовка AVI и PNG

Понадобится FFmpeg с `libx264` и опцией `reset_sar` фильтра `scale`.
Выполняйте примеры в одной сессии Bash. Если один из блоков завершился
с ошибкой, остановитесь и проверьте причину.
Замените `input.mp4` на свой смонтированный ролик. Команда вписывает видео
без обрезки изображения и делает его шестисекундным. У длинного ролика
она берёт первые шесть секунд, у короткого удерживает последний кадр.
PNG извлекается из последнего декодированного кадра AVI.

```bash
media="$PWD/startup-media"
avi=eva_animation_0x01_0x0_0x002_0x00.avi
png=eva_splash_0x01_0x0_0x002_0x00.png
mkdir -p "$media"

ffmpeg -n -i input.mp4 -map 0:v:0 -an -sn -dn \
  -vf 'scale=1280:480:force_original_aspect_ratio=decrease:force_divisible_by=2:reset_sar=1,pad=1280:480:(ow-iw)/2:(oh-ih)/2,fps=25,tpad=stop_mode=clone:stop_duration=6' \
  -t 6 -r 25 -fps_mode cfr -pix_fmt yuv420p \
  -c:v libx264 -profile:v baseline -level:v 3.1 -refs 1 -bf 0 \
  -b:v 1120k -minrate 1120k -maxrate 1120k -bufsize 2240k \
  -x264-params 'nal-hrd=cbr:vbv-maxrate=1120:vbv-bufsize=2240:force-cfr=1' \
  -bsf:v 'h264_metadata=colour_primaries=2:transfer_characteristics=2:matrix_coefficients=2' \
  -vtag H264 "$media/$avi"

ffmpeg -n -ss 5.96 -i "$media/$avi" -frames:v 1 -update 1 "$media/$png"
```

```bash
ffprobe -v error -count_frames \
  -show_entries stream=codec_name,profile,level,codec_tag_string,width,height,pix_fmt,r_frame_rate,has_b_frames,nb_read_frames:format=duration \
  -of compact "$media/$avi"

ffmpeg -hide_banner -i "$media/$avi" -map 0:v:0 -c:v copy \
  -bsf:v trace_headers -frames:v 1 -f null - 2>&1 |
  grep -E 'max_num_ref_frames|bit_rate_scale|bit_rate_value_minus1|cbr_flag'
```

Ожидается один видеопоток H.264 с тегом `H264`, профиль Constrained Baseline,
уровень 3.1, 1280×480, `yuv420p`, 25 кадров/с, без B-кадров и 150 кадров
за 6 секунд. В заголовках H.264 должны быть `max_num_ref_frames = 1`,
`bit_rate_scale = 2`, `bit_rate_value_minus1[0] = 4374` и
`cbr_flag[0] = 1`. Это соответствует CBR 1 120 000 бит/с. Средний битрейт
контейнера может немного отличаться.
[Документация FFmpeg](https://ffmpeg.org/ffmpeg-codecs.html#libx264_002c-libx264rgb)

## Установка через evocode

Используйте evocode с дополнением `ssh` на macOS или Linux. Команда проверяет,
что блок уже закодирован для экрана 1280×480 и режима `Animation + M`.
В `NBT_DEV_HOST` укажите SSH-адрес блока, а в `NBT_DIAG_HOST` — HSFZ-адрес
на той же машине. Установите `NBTEVO_OWN_VIN` в VIN вашей машины. Сохраните
проверенный ключ SSH в `~/.ssh/known_hosts` или укажите файл через
`--known-hosts`. Для каждой установки выберите новый локальный каталог
вне репозитория.

```bash
state="$HOME/nbt-backups/startup-001"
evocode startup install --host "$NBT_DEV_HOST" --diag-host "$NBT_DIAG_HOST" \
  --avi "$media/$avi" --png "$media/$png" --state-dir "$state"
```

По умолчанию dry-run проверяет файлы локально. Добавьте `--commit`, чтобы
сохранить оба оригинала, сверить оба временных файла на блоке и заменить
заставку. Сохраните весь каталог операции. При сбое после замены файла
evocode пытается вернуть оба оригинала. Для ручного отката выполните
команду ниже с тем же каталогом, затем добавьте `--commit`.

```bash
evocode startup rollback --host "$NBT_DEV_HOST" --diag-host "$NBT_DIAG_HOST" \
  --state-dir "$state"
```

После установки и отката раздел возвращается в режим только для чтения.
iDrive продолжает работать. Проверьте заставку при следующем обычном запуске.
Если в каталоге операции есть `intent.json`, а после прерванной операции
осталась пустая блокировка, убедитесь, что все установщики остановлены,
и только затем используйте
`startup rollback --recover-empty-lock --commit` с теми же параметрами
подключения и каталогом операции.

## Ручная установка по SSH

Подключитесь к своему блоку по локальному ENET. Нужны работающий SSH
с правами root и проверенный ключ блока в `known_hosts`.
[Руководство оператора](../AGENTS.ru.md) · [Документация по SSH](root-access.ru.md)

Из корня репозитория декодируйте текущий NCD, сохранённый через `evocode read`.
Для этого рецепта ожидаются значения `Animation` (2) и `M logo` (1).
Если выбран другой слот, сначала используйте [процедуру кодирования](../README.ru.md#быстрый-старт)
для подходящего CAFD или найдите файлы текущего слота.

```bash
evocode decode --ncd backup.ncd --catalog catalogs/cafd_00001ef6.full.json \
  --only STARTUP_TYPE STARTUP_EMBLEM
```

Укажите в `NBT_SSH` проверенный SSH-адрес, например псевдоним из SSH-конфига.
Если SSH не отвечает на macOS, проверьте, что маршрут к блоку проходит через ENET.
На проверенной прошивке `on -f /net/hu-omap/` выполняет файловые команды на
узле OMAP. Запишите путь к каталогу бэкапа, который выведет команда.
Продолжайте после успешной проверки обеих локальных копий по путям,
с которых iDrive читает файлы.

```bash
NBT_SSH=root@nbt-dev
runtime=/opt/car/data/eva/images
live=/fs/sda0$runtime
backup=$(mktemp -d "$PWD/startup-backup.XXXXXX")

hu() {
  ssh -T -o StrictHostKeyChecking=yes "$NBT_SSH" \
    "on -f /net/hu-omap/ /bin/sh -c '$1'"
}

printf '%s\n' "$backup"
(
  set -euo pipefail
  test "$(hu 'cat /opt/sys/etc/nbt_version.txt' | tr -d '\r')" = NBTevo_N18032I
  hu 'test ! -w /fs/sda0'
  for f in "$avi" "$png"; do
    hu "test -f $live/$f && test ! -L $live/$f && cat $live/$f" > "$backup/$f"
    test -s "$backup/$f"
    hu "cat $runtime/$f" | cmp "$backup/$f" -
  done
)
```

### Установка и проверка

Выполните блок после проверки слота и сохранения обоих файлов. Он передаёт
и сверяет оба файла перед заменой. Переименование в том же каталоге создаёт
для каждого активного файла отдельный inode и сохраняет заводские копии в
`/fs/sda0/repository/istep`. Функция возвращает раздел в режим только для
чтения и побайтно сверяет оба установленных файла по обоим путям.

```bash
install_pair() (
  set -euo pipefail
  payload=$1
  transfer=/tmp/evocode-startup
  suffix=.evocode-new-$$
  remount=0

  test -s "$payload/$avi" && test -s "$payload/$png" || exit 1
  hu "test ! -w /fs/sda0 && umask 077 && mkdir $transfer"

  cleanup() {
    rc=$?
    if [ "$remount" = 1 ]; then
      hu "rm -f $live/$avi$suffix $live/$png$suffix; mount -u -o ro /fs/sda0 && test ! -w /fs/sda0" || rc=1
    fi
    hu "test -d $transfer && test ! -L $transfer && rm -r $transfer" || rc=1
    exit "$rc"
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM

  for f in "$avi" "$png"; do
    hu "test -f $live/$f && test ! -L $live/$f && test ! -e $live/$f$suffix && test ! -L $live/$f$suffix"
    hu "cat > $transfer/$f" < "$payload/$f"
    hu "cat $transfer/$f" | cmp "$payload/$f" -
  done

  remount=1
  hu 'mount -u -o rw /fs/sda0 && test -w /fs/sda0'
  for f in "$avi" "$png"; do
    hu "cp $transfer/$f $live/$f$suffix && chmod 664 $live/$f$suffix"
    hu "cat $live/$f$suffix" | cmp "$payload/$f" -
  done
  hu "mv -f $live/$png$suffix $live/$png && mv -f $live/$avi$suffix $live/$avi"
  hu 'mount -u -o ro /fs/sda0 && test ! -w /fs/sda0'
  remount=0

  for f in "$avi" "$png"; do
    hu "cat $live/$f" | cmp "$payload/$f" -
    hu "cat $runtime/$f" | cmp "$payload/$f" -
  done
)

install_pair "$media"
```

Файлы заменяются по одному. Если замена или проверка завершается ошибкой,
проверьте доступ по SSH и состояние раздела. Если прерванная установка оставила
раздел доступным для записи, перед повтором выполните
`hu 'mount -u -o ro /fs/sda0'`. После обрыва связи на узле
OMAP может остаться каталог `/tmp/evocode-startup`. Удаляйте его только после
того, как убедитесь, что он остался от прерванной установки и установщик
уже остановился. Восстановите оба сохранённых файла той же функцией Bash.

```bash
install_pair "$backup"
```

Проверьте воспроизведение при следующем обычном запуске. Блок может проснуться
при открытии машины, а меню iDrive может появиться до конца ролика.
На проверенной прошивке заставка работала без отдельной подписи медиафайлов.
Изменения кодировки подписываются обычным способом.

Универсальная команда `evocode fw install` заменяет по одному файлу за вызов
на узле, куда попадает SSH. Этот рецепт устанавливает AVI и PNG вместе
на узле OMAP.
