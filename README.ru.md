# FlowMark

[English](README.md) · [Скачать FlowMark.exe](https://github.com/oreshkin75/FlowMark/releases/latest/download/FlowMark.exe) · [Сборка из исходников](BUILD.md)

FlowMark для Windows 11 x64 позволяет маркировать исходящий трафик по приложению, протоколу и порту назначения. Можно выбрать готовый маршрут XKeen или указать DSCP от 0 до 63. Маршрутизация по меткам зависит от настроек роутера.

![Русский интерфейс FlowMark с правилом для Steam на TCP-порту 80 и меткой DSCP 62](docs/flowmark-ru.jpg)

## Быстрый старт

1. Установите [Windows App Runtime 1.8 x64](https://aka.ms/windowsappsdk/1.8/latest/windowsappruntimeinstall-x64.exe) и запустите `FlowMark.exe`. Кнопка **EN** или **RU** переключает язык.
2. Нажмите **Новое правило**, выберите приложение, протокол, порт и метку. Нажмите **Сохранить** и подтвердите запрос прав администратора. Правило действует для новых соединений, поэтому переподключите приложение.
3. Для проверки исходящих пакетов установите [Npcap x64](https://npcap.com/#download) и нажмите **Проверить DSCP**. Для управления правилами Npcap не нужен.
