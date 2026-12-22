# Resúmenes SHA-256

Resúmenes de lo que el sistema usa sin incluirlo en el repositorio (imágenes, datos de referencia y modelos) y de los ficheros de configuración publicados. Completan la Tabla C.1 del anexo C de la memoria.

## Imágenes, datos de referencia y modelos

| Elemento | SHA-256 | Comprobación |
|---|---|---|
| Ubuntu Server 24.04.5 (`ubuntu-24.04.5-live-server-amd64.iso`) | `97f3d7ffb032c3eb3b23d2c8be9cc76e60c2c1f2c0146ba5ba9fe01cafae0fd8` | Coincide con el `SHA256SUMS` de Ubuntu |
| Windows 11, compilación 26300.9457, multiedición, es-es (`Windows11_Client_x64_es-es_26300_9457.iso`) | `9828703784880421e6602504dfd99064e4cb739cc9b20aba22e3934372a14f9a` | Coincide con el que publica Microsoft |
| Kali Linux 2026.2 para VirtualBox (`kali-linux-2026.2-virtualbox-amd64.7z`) | `41ed7ec51cdd3a5ca663ec09492261ba81acb26625fdda85ce7acb16909f3cee` | Coincide con el que publica Kali |
| Imagen `docker.elastic.co/elasticsearch/elasticsearch:9.5.6` | `79b4f1de4c15e6eca824723086a51e5934406d614d410cc11be77748cafac537` | Identificador de la imagen |
| Imagen `docker.elastic.co/kibana/kibana:9.5.6` | `c7ed45da5c3cfea020fc6c99ce027f4d21d19dab330379c5115d5eb95f6ecebc` | Identificador de la imagen |
| Perfil `sysmonconfig-15.21.xml` de sysmon-modular (revisión `a45dedb`) | `64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e` | Perfil de partida de `lab/victima/sysmon/sysmonconfig-tfg.xml` |
| Reglas ET Open (`suricata.rules`, paquete del 02/11/2026) | `e32ce662b32cf5d616d5e42848dd179f686c40d960dc7116ccbb0c78d2a1bfed` | Congeladas; 69 328 reglas, 53 359 activas |
| Catálogo ATT&CK Enterprise 19.2 (STIX) | `dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4` | Lo comprueban `obtener_catalogo_attack.sh` y `catalogo/carga.py` |
| Manifiesto de las referencias (`middleware/referencias/MANIFIESTO.sha256`) | `3404b4af3fa82cf33766c67c1ef9fcd241892c3b3b3a7876723f0cb776d13f53` | Lo comprueba `obtener_referencias.sh` |
| Manifiesto de las fuentes de las equivalencias (reglas de Wazuh, `mitre.db` y ET Open; 172 ficheros) | `b6a784d0774738d989bf6c2ca04eeee56afc713d8a31be05b8a4b2116f1a2a24` | Lo comprueba `tests/test_fuentes_reales.py` |
| Modelo `qwen3.5:9b` de Ollama (manifiesto) | `56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90` | Pesos: `02d45dc1cf451ba2475ac33b301c2dd8f985abe4c182ce04a1f2f5bf0260278d` |
| Modelo `qwen3-embedding:0.6b` de Ollama (manifiesto) | `ac6da0dfba84a81fdbfbaf330198c33cd77c4cdfc53e8bc50eb581914a15621d` | Pesos: `06507c7b42688469c4e7298b0a1e16deff06caf291cf0a5b278c308249c3e439` |

Las tablas `middleware/tablas/*.csv` llevan su resumen en el fichero `.sha256` de al lado.

## Ficheros de configuración

Calculados sobre los ficheros de este repositorio. Para comprobarlos desde la raíz: `sha256sum` de cada fichero y comparar con la tabla. En `agent.conf`, `local_rules.xml` y `tfg_sysmon_evento3.ps1` se han simplificado algunos comentarios respecto a las copias desplegadas; el contenido funcional es idéntico.

| Fichero | SHA-256 |
|---|---|
| `lab/soc/chrony/tfg-lab.conf` | `f216c8163e88a7f693fa90814b746dc472bf45d08cb4a3d9a9ac365f10a9b5d9` |
| `lab/soc/docker/daemon.json` | `ea0bc84d3f8a2bedcc8c905cb69119e372c9cc7ae17ba7fb16d27b07d5eab444` |
| `lab/soc/docker/tfg-docker-user.service` | `2191e85b55323be9a598644f4347b8fb3a23c727a74cce419960340e05bab24b` |
| `lab/soc/docker/tfg-docker-user.sh` | `4fcab1f77fc87e6b086e1b6b445c9a16404be40a3d21ae1c6bdaef05115284e4` |
| `lab/soc/elastic/docker-compose.yml` | `8ae211fa9c705e3cbc1bf9dc3a6873fcceb1d70563587d7f1ed0ac584c9932e4` |
| `lab/soc/elastic/instances.yml` | `b7010943322566b6fb47cf7d740707855c4abba8d6a113baf5c7d447400de4cd` |
| `lab/soc/elastic/kibana.yml.plantilla` | `1a22a3e29811660fbf9d9fe530164874c736580b8d96aeac0814a9196949f880` |
| `lab/soc/elastic/tfg-credenciales-elastic.sh` | `1ccb3e4bc7f8827a02eafe19f47fbcedf67c07d7acce87c1d064ab7eb74bfe2d` |
| `lab/soc/elastic/tfg-elastic-certs.sh` | `4110dbec049223bbda4b898d7e2b4efaac895aa679946f5bea8cd75b40d4464e` |
| `lab/soc/elastic/tfg-kibana-system.sh` | `45c3baaf79532d663617dea51b346ad165b71ac153dc93df00b05bd9bff68bed` |
| `lab/soc/ssh/10-tfg-hardening.conf` | `40d7558b00169deb9303815a6957ece100faad5b48714aa48f7d8e0be37cee30` |
| `lab/soc/suricata/.env.example` | `7912b978a0b5deebc85ee3f4be5e7da24d407114ed6792bc63624e38a227621c` |
| `lab/soc/suricata/docker-compose.yml` | `28b2fe3c0e31c6239cbe1ef833a040e66e50005f784eaa9509cb8a0f031c8b81` |
| `lab/soc/suricata/logrotate-tfg-suricata` | `e2a2feef1ccde6af9795e911119149a18863b8652c6cb7f299adbe5ef332d21d` |
| `lab/soc/suricata/suricata.yaml` | `d7e8ad222d11a51bbc16afdf260b6ca3e925cb7badd08a73d309022ad718a0fe` |
| `lab/soc/suricata/suricata.yaml.diff` | `6a7bcb7cd1ca3c774656cbca023fde1cbd8d0ef9d0aea011154045facf9cac39` |
| `lab/soc/suricata/tfg-local.rules` | `04f2af9af5f22bf03c617380adacd6424dbf768cb0b39fcb22fbf86c2613bdf3` |
| `lab/soc/suricata/tfg-nic-offload.service` | `b0a1a912470e4f0dc54f2dde070a1a3cd6f803e7e808b2d9c882ca59b279af2e` |
| `lab/soc/suricata/tfg_suricata_yaml.py` | `41f33424cb6402d84593de424e846b8f9d1ff31b10f0ad96b49ca5711e1c8b07` |
| `lab/soc/ufw/reglas-ufw.txt` | `0aa2f39cd17bb77a0321a2480144d78f2e093810126a629055f3ec08ea6e6718` |
| `lab/soc/usuarios/rol-tfg_analista_lectura.json` | `8e6e7b00d16174a265b5a0a83af71c0ebd2a0ff80abc08d5767713f2a80d8f4d` |
| `lab/soc/usuarios/rol-tfg_lectura_alertas.json` | `efdb5169aaddd0ce75f6e84598bd4c051b718785617e27e98a67238199ea41fd` |
| `lab/soc/usuarios/rol-tfg_middleware_escritura.json` | `2649e5876b1c38e7e636d99b526f69b0106b69d7e288f2f2fa99ea0a566aacba` |
| `lab/soc/usuarios/tfg-usuarios.sh` | `ac3e39ce87547d13e3f8d99d252d8111647fd74589b2308a84295e2ffbcffe43` |
| `lab/soc/wazuh/.env.example` | `66a868ed05ede90be00d20bfe78101aef2b75f93d2dd00b307c43fce82728d84` |
| `lab/soc/wazuh/agent.conf` | `3dc4368afe44ce295bb6db56893760457368753dcb1ba3779e3a887e91394865` |
| `lab/soc/wazuh/docker-compose.yml` | `68a8c6ebe0207872bae60b170e2c78de8730fc0ec5041b5494f103480ddeeb77` |
| `lab/soc/wazuh/internal_users.yml.plantilla` | `d34df03b30dc10026040b8579972478eaeabd02f050d9aa46803a8d2149de81f` |
| `lab/soc/wazuh/local_rules.xml` | `90f025d95b9b49b9d5039b350e836d4de53918d3f7d5183f7027a34e2ce85043` |
| `lab/soc/wazuh/tfg-credenciales.sh` | `29fb849d15e657e29c1afbff15066a641fe3d5fba82a4e4e84c4d029b4566b04` |
| `lab/soc/wazuh/wazuh_manager.conf` | `b48dc9e9e52e4ecc27726fb996505aea4e6314876cfe53ed22c65e65cf8e734c` |
| `lab/victima/sysmon/sysmonconfig-tfg.xml` | `70567b0e7d612358ad67ec58ec6de9fd7ed429132955126e689ffedac5b0ef9e` |
| `lab/victima/sysmon/sysmonconfig-tfg.xml.diff` | `21950171096cb815b6644dc83f70347244918d58d702b7dc0830bff05c692190` |
| `lab/victima/sysmon/tfg_sysmon_evento3.ps1` | `405dd3529a34a646e4b5d9a2da5e4036dae293f37844c1262c7447cdc3ceec5d` |
