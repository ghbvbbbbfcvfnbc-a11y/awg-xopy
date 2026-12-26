# burdilets

Небольшое Android-приложение для создания конфигураций WireGuard для сетевого сервиса Cloudflare WARP.

## Возможности

- создание локальной пары X25519-ключей;
- регистрация профиля через публичный API Cloudflare WARP;
- готовый `.conf`-файл с IPv4/IPv6 маршрутом;
- экспорт конфигурации в приложения для WireGuard;
- интерфейс на русском языке;
- иконка приложения `🪯`.

## Сборка

```bash
./gradlew assembleDebug
```

APK появится в `app/build/outputs/apk/debug/app-debug.apk`.

## Поддержите Tor Browser

Если проект помогает вам безопаснее работать с сетью, пожалуйста, поддержите Tor Browser донатом:

**https://donate.torproject.org/**
