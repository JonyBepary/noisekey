/* nice!nano / nRF52840 Pro Micro with Adafruit UF2 Bootloader (no SoftDevice, RMK layout)
 *
 * 0x0000_0000 .. 0x0000_1000 : MBR (4 KB, untouched)
 * 0x0000_1000 .. 0x000A_D000 : Application FLASH (688 KB, UF2-writable!)
 * 0x000A_D000 .. 0x000D_0000 : Reserved (140 KB)
 * 0x000D_0000 .. 0x000E_A000 : KV_STORE (104 KB, sequential-storage via nrf-mpsl)
 * 0x000E_A000 .. 0x000F_4000 : Safety margin (40 KB)
 * 0x000F_4000 .. 0x0010_0000 : Adafruit UF2 Bootloader + Settings (48 KB, untouched)
 */

MEMORY
{
  FLASH : ORIGIN = 0x00001000, LENGTH = 688K
  RAM   : ORIGIN = 0x20000008, LENGTH = 255K
}
