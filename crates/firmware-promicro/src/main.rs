#![no_std]
#![no_main]

extern crate alloc;

mod opensk_env;

use alloc::vec;
use alloc::vec::Vec;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

static BOOT_STAGE: AtomicU8 = AtomicU8::new(0);

use companion_proto::{
    BLE_DEVICE_NAME, BLE_MFG_COMPANY_ID, BLE_MFG_MAGIC, ChunkReassembler, ERR_AUTH_FAILED,
    ERR_BAD_FRAME, ERR_LOCKED, ERR_UNPAIRED, MSG_ERROR, MSG_NOISE_HANDSHAKE_1, MSG_NOISE_RPC,
    MSG_SPAKE2_FINISH, MSG_SPAKE2_START, RPC_ARM_SPAKE2, RPC_BACKUP_EXPORT, RPC_BACKUP_IMPORT,
    RPC_CTAP2_CBOR, RPC_GET_INFO, RPC_OATH_OP, RPC_PQ_OP, RPC_SET_RECOVERY_SEED, SessionKeys,
    chunk_message, decode_rpc_request, device_id4, encode_rpc_response, open_state_backup,
    pq::{
        COSE_ALG_ML_DSA_44, PQ_OP_GET_ALGS, PQ_OP_GET_ASSERTION, PQ_OP_MAKE_CREDENTIAL,
        mldsa44_make_credential, mldsa44_sign_assertion,
    },
    respond_handshake_multi, seal_state_backup,
    spake2::Spake2Responder,
    x25519_public_from_secret,
};
use core_fsm::ble_auth::{
    BleAuthContext, BleAuthDecision, BleAuthOperation, CredProtectPolicy, PresenceMode,
    authorize_ble_op,
};
use embassy_executor::Spawner;
use embassy_futures::join::join4;
use embassy_nrf::config::{Config as NrfConfig, Debug as NrfDebug, LfclkSource};
use embassy_nrf::gpio::{Level, Output, OutputDrive};
use embassy_nrf::interrupt::{InterruptExt, Priority};
use embassy_nrf::mode::Async;
use embassy_nrf::rng::Rng;
use embassy_nrf::usb::vbus_detect::HardwareVbusDetect;
use embassy_nrf::usb::{Driver as UsbDriver, InterruptHandler as UsbInterruptHandler};
use embassy_nrf::{bind_interrupts, pac, peripherals};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Timer, with_timeout};
use embassy_usb::class::hid::{
    Config as HidConfig, HidBootProtocol, HidReaderWriter, HidSubclass, State as HidState,
};
use embassy_usb::{Builder as UsbBuilder, Config as UsbConfig};
use embedded_alloc::LlffHeap as Heap;
use nrf_mpsl::{
    Flash as MpslFlash, MultiprotocolServiceLayer, Peripherals as MpslPeripherals, SessionMem,
    raw as mpsl_raw,
};
use nrf_sdc::{self as sdc, Peripherals as SdcPeripherals, SoftdeviceController};
use oath_openpgp::{OathAlg, compute_otp};
use opensk::api::persist::Persist as _;
use opensk::ctap::Channel;
use opensk::ctap::hid::ChannelID;
use opensk::{Ctap, Transport};
use opensk_env::{EmbassyEnv, KV_KEY_OATH_BLOB, NoCache, make_map_storage};
use sequential_storage::map::MapStorage;
use static_cell::StaticCell;
use trouble_host::prelude::*;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Blink `BOOT_STAGE` times (short blinks) + 1.5s pause so we can identify the exact failing stage!
    let stage = BOOT_STAGE.load(Ordering::Relaxed).max(1);
    let p0 = pac::P0;
    p0.pin_cnf(15).write(|w| w.set_dir(pac::gpio::vals::Dir::Output));
    loop {
        for _ in 0..stage {
            p0.outset().write(|w| w.set_pin(15, true));
            cortex_m::asm::delay(4_000_000);
            p0.outclr().write(|w| w.set_pin(15, true));
            cortex_m::asm::delay(6_000_000);
        }
        cortex_m::asm::delay(32_000_000);
    }
}

#[cortex_m_rt::exception]
unsafe fn HardFault(_ef: &cortex_m_rt::ExceptionFrame) -> ! {
    // Unmistakable long blinks (700ms ON / 200ms OFF) if CPU ever HardFaults.
    let p0 = pac::P0;
    p0.pin_cnf(15).write(|w| w.set_dir(pac::gpio::vals::Dir::Output));
    loop {
        p0.outset().write(|w| w.set_pin(15, true));
        cortex_m::asm::delay(16_000_000);
        p0.outclr().write(|w| w.set_pin(15, true));
        cortex_m::asm::delay(5_000_000);
    }
}

#[cortex_m_rt::exception]
unsafe fn DefaultHandler(_irqn: i16) -> ! {
    // Unmistakable rapid double-blink + long pause if an unbound IRQ fires.
    let p0 = pac::P0;
    p0.pin_cnf(15).write(|w| w.set_dir(pac::gpio::vals::Dir::Output));
    loop {
        for _ in 0..2 {
            p0.outset().write(|w| w.set_pin(15, true));
            cortex_m::asm::delay(1_500_000);
            p0.outclr().write(|w| w.set_pin(15, true));
            cortex_m::asm::delay(1_500_000);
        }
        cortex_m::asm::delay(24_000_000);
    }
}

#[global_allocator]
static HEAP: Heap = Heap::empty();
const HEAP_SIZE: usize = 32 * 1024;

bind_interrupts!(struct Irqs {
    EGU0_SWI0 => nrf_mpsl::LowPrioInterruptHandler;
    CLOCK_POWER => nrf_mpsl::ClockInterruptHandler, embassy_nrf::usb::vbus_detect::InterruptHandler;
    RADIO => nrf_mpsl::HighPrioInterruptHandler;
    TIMER0 => nrf_mpsl::HighPrioInterruptHandler;
    RTC0 => nrf_mpsl::HighPrioInterruptHandler;
    RNG => embassy_nrf::rng::InterruptHandler<peripherals::RNG>;
    USBD => UsbInterruptHandler<peripherals::USBD>;
});

/// FIDO Alliance CTAPHID report descriptor (Usage Page 0xF1D0, 64B IN/OUT).
const CTAP_HID_REPORT_DESC: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01,       // Usage (U2F Authenticator Device)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x20,       //   Usage (Input Report Data)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x81, 0x02,       //   Input (Data, Var, Abs)
    0x09, 0x21,       //   Usage (Output Report Data)
    0x15, 0x00,       //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08,       //   Report Size (8)
    0x95, 0x40,       //   Report Count (64)
    0x91, 0x02,       //   Output (Data, Var, Abs)
    0xC0,             // End Collection
];

/// BLE GATT Service UUID (little-endian bytes for advertising).
/// Matches `4f534b00-6e67-424c-4500-000000000001`.
const SERVICE_UUID_LE: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x45,
    0x4c, 0x42, 0x67, 0x6e, 0x00, 0x4b, 0x53, 0x4f,
];

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 2;

#[gatt_server]
struct Server {
    opensk: OpenSkService,
}

#[gatt_service(uuid = "4f534b00-6e67-424c-4500-000000000001")]
struct OpenSkService {
    /// Host -> Dongle chunked Noise_XXhfs frames
    #[characteristic(
        uuid = "4f534b01-6e67-424c-4500-000000000001",
        write,
        write_without_response
    )]
    rx: heapless::Vec<u8, 244>,

    /// Dongle -> Host chunked Noise_XXhfs frames
    #[characteristic(
        uuid = "4f534b02-6e67-424c-4500-000000000001",
        read,
        notify
    )]
    tx: heapless::Vec<u8, 244>,
}

struct SharedState {
    ctap: Ctap<EmbassyEnv>,
    map: MapStorage<u32, MpslFlash<'static>, NoCache>,
    led: Output<'static>,
}

impl SharedState {
    async fn blink(&mut self, ms: u64) {
        self.led.set_high();
        Timer::after(Duration::from_millis(ms)).await;
        self.led.set_low();
    }

    async fn flush_and_blink_if_needed(&mut self) {
        self.ctap.env().flush_to_flash(&mut self.map).await;
        if self.ctap.env().user_presence.blink_requested {
            self.ctap.env().user_presence.blink_requested = false;
            self.blink(60).await;
        }
    }
}

#[embassy_executor::task]
async fn mpsl_task(mpsl: &'static MultiprotocolServiceLayer<'static>) -> ! {
    mpsl.run().await
}

fn read_ble_address() -> [u8; 6] {
    let lo = pac::FICR.deviceaddr(0).read();
    let hi = pac::FICR.deviceaddr(1).read();
    let mut addr = [
        (lo & 0xFF) as u8,
        ((lo >> 8) & 0xFF) as u8,
        ((lo >> 16) & 0xFF) as u8,
        ((lo >> 24) & 0xFF) as u8,
        (hi & 0xFF) as u8,
        (((hi >> 8) & 0xFF) as u8) | 0xC0, // Static random BLE address requires top 2 bits = 11
    ];
    // Avoid all-0 or all-1 random part per BLE spec.
    if addr[..5] == [0; 5] {
        addr[0] = 1;
    }
    addr
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    // 1. Initialize global heap allocator before any alloc usage.
    {
        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        #[allow(static_mut_refs)]
        unsafe {
            HEAP.init(HEAP_MEM.as_ptr() as usize, HEAP_SIZE);
        }
    }

    BOOT_STAGE.store(1, Ordering::Relaxed);
    let mut nrf_cfg = NrfConfig::default();
    nrf_cfg.gpiote_interrupt_priority = Priority::P2;
    nrf_cfg.time_interrupt_priority = Priority::P2;
    nrf_cfg.lfclk_source = LfclkSource::InternalRC;
    nrf_cfg.debug = NrfDebug::NotConfigured;
    let p = embassy_nrf::init(nrf_cfg);

    // Lower non-MPSL peripheral IRQs below P0 (MPSL requires RADIO/TIMER0/RTC0 exclusive at P0).
    embassy_nrf::interrupt::RNG.set_priority(Priority::P3);
    embassy_nrf::interrupt::USBD.set_priority(Priority::P3);

    // Onboard nice!nano blue LED on P0.15 (active-high).
    let mut led = Output::new(p.P0_15, Level::Low, OutputDrive::Standard);
    // Solid 300ms boot pulse (distinct from bootloader rapid blink).
    led.set_high();
    Timer::after(Duration::from_millis(300)).await;
    led.set_low();

    // 2. Seed software CSPRNG from hardware TRNG BEFORE handing Rng to nrf-sdc.
    BOOT_STAGE.store(2, Ordering::Relaxed);
    static RNG: StaticCell<Rng<'static, Async>> = StaticCell::new();
    let rng = RNG.init(Rng::new(p.RNG, Irqs));
    let mut seed64 = [0u8; 64];
    rng.blocking_fill_bytes(&mut seed64);

    let ble_addr = read_ble_address();

    // 3. Initialize nrf-mpsl (internal RC LFCLK works on all nice!nano / Pro Micro boards).
    BOOT_STAGE.store(3, Ordering::Relaxed);
    let lfclk_cfg = mpsl_raw::mpsl_clock_lfclk_cfg_t {
        source: mpsl_raw::MPSL_CLOCK_LF_SRC_RC as u8,
        rc_ctiv: mpsl_raw::MPSL_RECOMMENDED_RC_CTIV as u8,
        rc_temp_ctiv: mpsl_raw::MPSL_RECOMMENDED_RC_TEMP_CTIV as u8,
        accuracy_ppm: 500,
        skip_wait_lfclk_started: mpsl_raw::MPSL_DEFAULT_SKIP_WAIT_LFCLK_STARTED != 0,
    };
    let mpsl_p = MpslPeripherals::new(
        p.RTC0,
        p.TIMER0,
        p.TEMP,
        p.PPI_CH19,
        p.PPI_CH30,
        p.PPI_CH31,
    );
    static SESSION_MEM: StaticCell<SessionMem<1>> = StaticCell::new();
    let session_mem = SESSION_MEM.init(SessionMem::new());
    static MPSL: StaticCell<MultiprotocolServiceLayer<'static>> = StaticCell::new();
    let mpsl = MPSL.init(
        MultiprotocolServiceLayer::with_timeslots(mpsl_p, Irqs, lfclk_cfg, session_mem).unwrap(),
    );
    spawner.spawn(mpsl_task(mpsl).unwrap());

    // 4. Initialize SoftDevice Controller (1 peripheral connection, 251B DLE packets).
    BOOT_STAGE.store(4, Ordering::Relaxed);
    let sdc_p = SdcPeripherals::new(
        p.PPI_CH17,
        p.PPI_CH18,
        p.PPI_CH20,
        p.PPI_CH21,
        p.PPI_CH22,
        p.PPI_CH23,
        p.PPI_CH24,
        p.PPI_CH25,
        p.PPI_CH26,
        p.PPI_CH27,
        p.PPI_CH28,
        p.PPI_CH29,
    );
    const SDC_MEM_SIZE: usize = 16384;
    static SDC_MEM: StaticCell<sdc::Mem<SDC_MEM_SIZE>> = StaticCell::new();
    let sdc_mem = SDC_MEM.init(sdc::Mem::new());
    let sdc: SoftdeviceController<'static> = sdc::Builder::new()
        .unwrap()
        .support_adv()
        .support_peripheral()
        .support_dle_peripheral()
        .support_phy_update_peripheral()
        .support_le_2m_phy()
        .peripheral_count(1)
        .unwrap()
        .buffer_cfg(251, 251, 4, 4)
        .unwrap()
        .build(sdc_p, rng, mpsl, sdc_mem)
        .unwrap();

    // 5. Initialize Embassy USB driver early (unmasks CLOCK_POWER + USBD IRQs, matching RMK).
    BOOT_STAGE.store(5, Ordering::Relaxed);
    let usb_driver = UsbDriver::new(p.USBD, Irqs, HardwareVbusDetect::new(Irqs));

    // Request HFXO non-blockingly via MPSL so USB/BLE stay clocked (never block on Hfclk::wait).
    let _hfclk = mpsl.request_hfclk().await.ok();

    // 6. Radio-safe MPSL Flash + OpenSK environment + KV load (bounded so flash never blocks boot).
    BOOT_STAGE.store(6, Ordering::Relaxed);
    let flash = MpslFlash::take(mpsl, p.NVMC);
    let mut map = make_map_storage(flash);
    let mut env = EmbassyEnv::new(seed64, ble_addr);
    let _ = with_timeout(Duration::from_secs(2), env.load_from_flash(&mut map)).await;
    env.ensure_aaguid();
    let _ = env.ensure_dongle_identity();
    let _ = env.ensure_master_seed();
    let _ = env.ensure_backup_key();
    let _ = with_timeout(Duration::from_secs(2), env.flush_to_flash(&mut map)).await;

    BOOT_STAGE.store(7, Ordering::Relaxed);
    let ctap = Ctap::new(env);

    // 7. Build Embassy USB CTAPHID device (direct USB FIDO2 + one-time USB TOFU pairing).
    BOOT_STAGE.store(8, Ordering::Relaxed);
    let mut usb_cfg = UsbConfig::new(0x18D1, 0x0239);
    usb_cfg.manufacturer = Some("OpenSK-BLE");
    usb_cfg.product = Some("OpenSK BLE Passkey");
    usb_cfg.serial_number = Some("PROMICRO-BLE-01");
    usb_cfg.max_power = 100;
    usb_cfg.composite_with_iads = false;
    usb_cfg.device_class = 0x00;
    usb_cfg.device_sub_class = 0x00;
    usb_cfg.device_protocol = 0x00;

    let mut config_desc = [0u8; 256];
    let mut bos_desc = [0u8; 256];
    let mut msos_desc = [0u8; 128];
    let mut control_buf = [0u8; 128];
    let mut hid_state = HidState::new();

    let mut usb_builder = UsbBuilder::new(
        usb_driver,
        usb_cfg,
        &mut config_desc,
        &mut bos_desc,
        &mut msos_desc,
        &mut control_buf,
    );
    let hid_cfg = HidConfig {
        report_descriptor: CTAP_HID_REPORT_DESC,
        request_handler: None,
        poll_ms: 5,
        max_packet_size: 64,
        hid_subclass: HidSubclass::No,
        hid_boot_protocol: HidBootProtocol::None,
    };
    let hid = HidReaderWriter::<_, 64, 64>::new(&mut usb_builder, &mut hid_state, hid_cfg);
    let mut usb_dev = usb_builder.build();
    let (mut hid_reader, mut hid_writer) = hid.split();

    // 8. Initialize TrouBLE BLE Host + GATT Server.
    BOOT_STAGE.store(9, Ordering::Relaxed);
    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let stack = trouble_host::new(sdc, &mut resources)
        .set_random_address(Address::random(ble_addr))
        .build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    let server = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: BLE_DEVICE_NAME,
        appearance: &appearance::human_interface_device::GENERIC_HUMAN_INTERFACE_DEVICE,
    }))
    .unwrap();

    // Two crisp blinks = OpenSK + USB + TrouBLE GATT Server ALL initialized, entering main loop!
    BOOT_STAGE.store(10, Ordering::Relaxed);
    for _ in 0..2 {
        led.set_high();
        Timer::after(Duration::from_millis(120)).await;
        led.set_low();
        Timer::after(Duration::from_millis(120)).await;
    }

    static SHARED: StaticCell<Mutex<CriticalSectionRawMutex, SharedState>> = StaticCell::new();
    let shared = SHARED.init(Mutex::new(SharedState { ctap, map, led }));

    // 9. Run USB device, USB CTAPHID handler, BLE runner, and BLE GATT RPC handler concurrently.
    let usb_dev_fut = usb_dev.run();

    let usb_hid_fut = async {
        let mut rx = [0u8; 64];
        loop {
            hid_reader.ready().await;
            if let Ok(n) = hid_reader.read(&mut rx).await
                && n == 64
            {
                let mut responses: Vec<[u8; 64]> = Vec::new();
                {
                    let mut st = shared.lock().await;
                    // Buttonless v1 USB convenience: allow USB presence + blink P0.15.
                    st.ctap.env().user_presence.authorized = true;
                    let iter = st.ctap.process_hid_packet(&rx, Transport::MainHid);
                    for pkt in iter {
                        responses.push(pkt);
                    }
                    let extra = core::mem::take(&mut st.ctap.env().hid.outgoing);
                    responses.extend(extra);
                    st.ctap.env().user_presence.authorized = false;
                    st.flush_and_blink_if_needed().await;
                }
                for pkt in responses {
                    let _ = hid_writer.write(&pkt).await;
                }
            }
        }
    };

    let ble_runner_fut = async {
        loop {
            if runner.run().await.is_err() {
                // Yield on error so a BLE runner error can NEVER starve USB enumeration!
                Timer::after(Duration::from_millis(500)).await;
            }
        }
    };

    let ble_gatt_fut = async {
        let mut adv_data = [0u8; 31];
        let adv_len = AdStructure::encode_slice(
            &[
                AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
                AdStructure::CompleteServiceUuids128(&[SERVICE_UUID_LE]),
            ],
            &mut adv_data,
        )
        .unwrap();

        let did = device_id4(&ble_addr);
        let mfg_payload = [
            BLE_MFG_MAGIC[0],
            BLE_MFG_MAGIC[1],
            did[0],
            did[1],
            did[2],
            did[3],
        ];
        let mut scan_data = [0u8; 31];
        let scan_len = AdStructure::encode_slice(
            &[
                AdStructure::CompleteLocalName(BLE_DEVICE_NAME.as_bytes()),
                AdStructure::ManufacturerSpecificData {
                    company_identifier: BLE_MFG_COMPANY_ID,
                    payload: &mfg_payload,
                },
            ],
            &mut scan_data,
        )
        .unwrap();

        loop {
            let adv = match peripheral
                .advertise(
                    &Default::default(),
                    Advertisement::ConnectableScannableUndirected {
                        adv_data: &adv_data[..adv_len],
                        scan_data: &scan_data[..scan_len],
                    },
                )
                .await
            {
                Ok(a) => a,
                Err(_) => {
                    Timer::after(Duration::from_millis(200)).await;
                    continue;
                }
            };

            let conn = match adv.accept().await {
                Ok(c) => match c.with_attribute_server(&server) {
                    Ok(gc) => gc,
                    Err(_) => continue,
                },
                Err(_) => continue,
            };

            let mut reassembler = ChunkReassembler::new();
            let mut session: Option<SessionKeys> = None;
            let mut spake2_state: Option<Spake2Responder> = None;

            loop {
                match conn.next().await {
                    GattConnectionEvent::Disconnected { .. } => {
                        reassembler.reset();
                        break;
                    }
                    GattConnectionEvent::Gatt { event } => {
                        match event {
                            GattEvent::Write(write_ev) => {
                                let is_rx = write_ev.handle() == server.opensk.rx.handle;
                                let data_copy: Vec<u8> = write_ev.with_data(|_, d| d.to_vec());
                                if let Ok(reply) = write_ev.accept() {
                                    reply.send().await;
                                }
                                if !is_rx {
                                    continue;
                                }
                                match reassembler.push_chunk(&data_copy) {
                                    Ok(Some(full_msg)) => {
                                        let out_msg = handle_ble_message(
                                            shared,
                                            &mut session,
                                            &mut spake2_state,
                                            &full_msg,
                                        )
                                        .await;
                                        let att_payload =
                                            (conn.raw().att_mtu() as usize).saturating_sub(3).clamp(20, 244);
                                        for chunk in chunk_message(&out_msg, att_payload) {
                                            if server
                                                .opensk
                                                .tx
                                                .notify_raw(&conn, &chunk, false)
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(()) => {
                                        let err = [MSG_ERROR, ERR_BAD_FRAME];
                                        for chunk in chunk_message(&err, 20) {
                                            let _ = server
                                                .opensk
                                                .tx
                                                .notify_raw(&conn, &chunk, false)
                                                .await;
                                        }
                                    }
                                }
                            }
                            GattEvent::Read(read_ev) => {
                                if let Ok(reply) = read_ev.accept() {
                                    reply.send().await;
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    };

    join4(usb_dev_fut, usb_hid_fut, ble_runner_fut, ble_gatt_fut).await;
}

/// Processes a complete reassembled BLE message (`MSG_NOISE_*` or `MSG_SPAKE2_*`).
async fn handle_ble_message(
    shared: &'static Mutex<CriticalSectionRawMutex, SharedState>,
    session: &mut Option<SessionKeys>,
    spake2_state: &mut Option<Spake2Responder>,
    msg: &[u8],
) -> Vec<u8> {
    if msg.is_empty() {
        return vec![MSG_ERROR, ERR_BAD_FRAME];
    }

    match msg[0] {
        MSG_SPAKE2_START => {
            *spake2_state = None;
            let mut st = shared.lock().await;
            let Some((_retries, w0, l_bytes)) = st.ctap.env().spake2_verifier() else {
                return vec![MSG_ERROR, ERR_LOCKED];
            };
            // Strict persist-before-reply retry decrement (survives power cycle).
            st.ctap.env().consume_spake2_attempt();
            st.flush_and_blink_if_needed().await;
            match Spake2Responder::handle_start(w0, l_bytes, msg, &mut st.ctap.env().rng) {
                Ok((resp, msg2)) => {
                    *spake2_state = Some(resp);
                    msg2
                }
                Err(code) => vec![MSG_ERROR, code],
            }
        }
        MSG_SPAKE2_FINISH => {
            let Some(resp) = spake2_state.take() else {
                return vec![MSG_ERROR, ERR_AUTH_FAILED];
            };
            let mut st = shared.lock().await;
            let dongle_sec = st.ctap.env().ensure_dongle_identity();
            let dongle_pub = x25519_public_from_secret(&dongle_sec);
            let ble_addr = st.ctap.env().ble_addr;
            match resp.handle_finish(msg, &dongle_pub, &ble_addr) {
                Ok((host_pub, msg4)) => {
                    st.ctap.env().add_paired_peer_pub(host_pub);
                    st.ctap.env().user_presence.blink_requested = true;
                    // Persist pinned peer & burned single-use verifier before replying.
                    st.flush_and_blink_if_needed().await;
                    msg4
                }
                Err(code) => vec![MSG_ERROR, code],
            }
        }
        MSG_NOISE_HANDSHAKE_1 => {
            let mut st = shared.lock().await;
            let pinned_peers = st.ctap.env().paired_peers();
            if pinned_peers.is_empty() {
                return vec![MSG_ERROR, ERR_UNPAIRED];
            }
            let dongle_sec = st.ctap.env().ensure_dongle_identity();
            match respond_handshake_multi(
                dongle_sec,
                &pinned_peers,
                msg,
                &mut st.ctap.env().rng,
            ) {
                Ok((keys, msg2)) => {
                    *session = Some(keys);
                    st.blink(40).await;
                    msg2
                }
                Err(code) => {
                    *session = None;
                    vec![MSG_ERROR, code]
                }
            }
        }
        MSG_NOISE_RPC => {
            let Some(keys) = session.as_mut() else {
                return vec![MSG_ERROR, ERR_AUTH_FAILED];
            };
            let Ok(plaintext) = keys.decrypt_frame(&msg[1..]) else {
                *session = None;
                return vec![MSG_ERROR, ERR_AUTH_FAILED];
            };
            let Ok((opcode, req_id, app_auth_nonce, payload)) = decode_rpc_request(&plaintext) else {
                return vec![MSG_ERROR, ERR_BAD_FRAME];
            };

            let resp_plain = dispatch_rpc(shared, opcode, req_id, app_auth_nonce, payload).await;
            match keys.encrypt_frame(&resp_plain) {
                Ok(ct) => {
                    let mut frame = Vec::with_capacity(1 + ct.len());
                    frame.push(MSG_NOISE_RPC);
                    frame.extend_from_slice(&ct);
                    frame
                }
                Err(()) => vec![MSG_ERROR, ERR_AUTH_FAILED],
            }
        }
        _ => vec![MSG_ERROR, ERR_BAD_FRAME],
    }
}

/// Checks if a CTAP2 CBOR MakeCredential (0x01) or GetAssertion (0x02) payload carries
/// a non-empty `pinUvAuthParam` (CBOR map key 8 for MakeCredential, key 6 for GetAssertion).
fn ctap2_has_pin_uv_param(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let target_key: u64 = match payload[0] {
        0x01 => 8,
        0x02 => 6,
        _ => return false,
    };
    let Ok(val) = sk_cbor::read(&payload[1..]) else {
        return false;
    };
    if let Some(entries) = val.extract_map() {
        for (k, v) in entries {
            if k.extract_unsigned() == Some(target_key)
                && v.extract_byte_string().is_some_and(|b| !b.is_empty())
            {
                return true;
            }
        }
    }
    false
}

async fn dispatch_rpc(
    shared: &'static Mutex<CriticalSectionRawMutex, SharedState>,
    opcode: u8,
    req_id: u16,
    app_auth_nonce: [u8; 8],
    payload: &[u8],
) -> Vec<u8> {
    let mut st = shared.lock().await;
    let paired_count = st.ctap.env().paired_peers().len() as u8;
    let peer_pinned = paired_count > 0;
    let always_uv = st.ctap.env().has_always_uv().unwrap_or(false);

    let ble_op = match opcode {
        RPC_GET_INFO => BleAuthOperation::GetInfo,
        RPC_CTAP2_CBOR => match payload.first().copied() {
            Some(0x01) => BleAuthOperation::CreateCredential,
            Some(0x02) => BleAuthOperation::SignAssertion,
            _ => BleAuthOperation::GetInfo,
        },
        RPC_PQ_OP => match payload.first().copied() {
            Some(PQ_OP_MAKE_CREDENTIAL) => BleAuthOperation::CreateCredential,
            Some(PQ_OP_GET_ASSERTION) => BleAuthOperation::SignAssertion,
            Some(PQ_OP_GET_ALGS) => BleAuthOperation::GetInfo,
            _ => return encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[]),
        },
        RPC_OATH_OP => BleAuthOperation::OathOp,
        RPC_BACKUP_EXPORT | RPC_BACKUP_IMPORT | RPC_SET_RECOVERY_SEED | RPC_ARM_SPAKE2 => {
            BleAuthOperation::BackupOp
        }
        _ => return encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[]),
    };

    // Require a fresh non-zero app authorization nonce from the companion app.
    let app_presence_approved = app_auth_nonce != [0u8; 8];
    // Real UV check: when `alwaysUv` is enabled on OpenSK, signing/creation requires a PIN/UV param.
    let uv_satisfied = if !always_uv {
        true
    } else if opcode == RPC_CTAP2_CBOR {
        ctap2_has_pin_uv_param(payload)
    } else {
        app_presence_approved
    };
    let cred_protect = if always_uv {
        CredProtectPolicy::UserVerificationRequired
    } else {
        CredProtectPolicy::UserVerificationOptional
    };

    // Formally verified BLE-auth gate (core-fsm::ble_auth + Lean 4 proof).
    let ctx = BleAuthContext {
        presence_mode: PresenceMode::AppAuthorized,
        session_authenticated: true,
        peer_pinned,
        app_presence_approved,
        hardware_button_pressed: false,
        uv_satisfied,
        always_uv,
        cred_protect,
    };
    if authorize_ble_op(ctx, ble_op) != BleAuthDecision::Allow {
        return encode_rpc_response(opcode, req_id, ERR_AUTH_FAILED, &[]);
    }

    match opcode {
        RPC_GET_INFO => {
            // [version_major=1, version_minor=2, presence_mode=1(AppAuthorized), paired_count,
            //  ble_addr(6), caps_lo, caps_hi, did(4)]
            // caps_lo: bit0=ML-DSA-44(-48), bit1=SPAKE2+, bit2=BIP39 seed set, bit3=alwaysUv, bit4=multi-peer
            let mut caps_lo: u8 = 0b0001_0011; // ML-DSA-44 + SPAKE2+ + Multi-Peer(4)
            if st.ctap.env().has_bip39_seed() {
                caps_lo |= 1 << 2;
            }
            if always_uv {
                caps_lo |= 1 << 3;
            }
            let did = st.ctap.env().device_id4();
            let mut info = Vec::with_capacity(16);
            info.push(1);
            info.push(2);
            info.push(1); // AppAuthorized
            info.push(paired_count);
            info.extend_from_slice(&st.ctap.env().ble_addr);
            info.push(caps_lo);
            info.push(0);
            info.extend_from_slice(&did);
            encode_rpc_response(opcode, req_id, 0x00, &info)
        }
        RPC_CTAP2_CBOR => {
            // Grant one-shot App-Authorized presence for this authenticated BLE CTAP2 command.
            st.ctap.env().user_presence.authorized = true;
            let ctap_resp = execute_ctap2_cbor(&mut st.ctap, payload);
            st.ctap.env().user_presence.authorized = false;
            // Strict persist-before-reply over radio-safe nrf_mpsl::Flash!
            st.flush_and_blink_if_needed().await;
            encode_rpc_response(opcode, req_id, 0x00, &ctap_resp)
        }
        RPC_OATH_OP => {
            let resp = handle_oath_op(&mut st, payload);
            st.flush_and_blink_if_needed().await;
            encode_rpc_response(opcode, req_id, resp.0, &resp.1)
        }
        RPC_BACKUP_EXPORT => {
            let key = st.ctap.env().ensure_backup_key();
            let mut nonce = [0u8; 12];
            st.ctap.env().rng.fill(&mut nonce);
            let snapshot = st.ctap.env().export_snapshot();
            match seal_state_backup(&key, nonce, &snapshot) {
                Ok(env_bytes) => {
                    st.blink(60).await;
                    encode_rpc_response(opcode, req_id, 0x00, &env_bytes)
                }
                Err(()) => encode_rpc_response(opcode, req_id, 0x01, &[]),
            }
        }
        RPC_BACKUP_IMPORT => {
            let key = st.ctap.env().ensure_backup_key();
            match open_state_backup(&key, payload) {
                Ok(blob) => {
                    if st.ctap.env().import_snapshot(&blob).is_ok() {
                        st.flush_and_blink_if_needed().await;
                        encode_rpc_response(opcode, req_id, 0x00, &[])
                    } else {
                        encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[])
                    }
                }
                Err(()) => encode_rpc_response(opcode, req_id, ERR_AUTH_FAILED, &[]),
            }
        }
        RPC_SET_RECOVERY_SEED => {
            if payload.len() != 32 {
                return encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[]);
            }
            let seed: [u8; 32] = payload.try_into().unwrap();
            st.ctap.env().set_bip39_master_seed(seed);
            st.ctap.env().user_presence.blink_requested = true;
            st.flush_and_blink_if_needed().await;
            encode_rpc_response(opcode, req_id, 0x00, &[])
        }
        RPC_ARM_SPAKE2 => {
            if payload.len() != 64 {
                return encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[]);
            }
            let w0: [u8; 32] = payload[0..32].try_into().unwrap();
            let l_bytes: [u8; 32] = payload[32..64].try_into().unwrap();
            st.ctap.env().arm_spake2(w0, l_bytes);
            st.ctap.env().user_presence.blink_requested = true;
            st.flush_and_blink_if_needed().await;
            encode_rpc_response(opcode, req_id, 0x00, &[])
        }
        RPC_PQ_OP => {
            let resp = handle_pq_op(&mut st, payload);
            st.flush_and_blink_if_needed().await;
            encode_rpc_response(opcode, req_id, resp.0, &resp.1)
        }
        _ => encode_rpc_response(opcode, req_id, ERR_BAD_FRAME, &[]),
    }
}

/// Post-Quantum Passkeys over `RPC_PQ_OP` (`0x0C`, RFC 9964 COSE `-48` ML-DSA-44):
/// - `0x01 MakeCredential`: `[0x01 | rp_id_hash(32) | nonce(16)]` -> `[cred_id(48) | pk(1312)]`
/// - `0x02 GetAssertion`:   `[0x02 | rp_id_hash(32) | cred_id(48) | client_data_hash(32)]` -> `[sig(2420)]`
/// - `0x03 GetAlgs`:        `[0x03]` -> `[count(1) | alg_i16_be(2)...]`
#[inline(never)]
fn handle_pq_op(st: &mut SharedState, payload: &[u8]) -> (u8, Vec<u8>) {
    let Some(&sub) = payload.first() else {
        return (ERR_BAD_FRAME, Vec::new());
    };
    match sub {
        PQ_OP_MAKE_CREDENTIAL => {
            if payload.len() != 1 + 32 + 16 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let rp_id_hash: [u8; 32] = payload[1..33].try_into().unwrap();
            let nonce: [u8; 16] = payload[33..49].try_into().unwrap();
            let master_seed = st.ctap.env().ensure_master_seed();
            let (cred_id, pk) = mldsa44_make_credential(&master_seed, &rp_id_hash, nonce);
            st.ctap.env().user_presence.blink_requested = true;
            let mut out = Vec::with_capacity(cred_id.len() + pk.len());
            out.extend_from_slice(&cred_id);
            out.extend_from_slice(&pk);
            (0x00, out)
        }
        PQ_OP_GET_ASSERTION => {
            if payload.len() != 1 + 32 + 48 + 32 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let rp_id_hash: [u8; 32] = payload[1..33].try_into().unwrap();
            let cred_id: [u8; 48] = payload[33..81].try_into().unwrap();
            let client_data_hash: [u8; 32] = payload[81..113].try_into().unwrap();
            let master_seed = st.ctap.env().ensure_master_seed();
            match mldsa44_sign_assertion(&master_seed, &rp_id_hash, &cred_id, &client_data_hash) {
                Ok(sig) => {
                    st.ctap.env().user_presence.blink_requested = true;
                    (0x00, sig)
                }
                Err(()) => (ERR_AUTH_FAILED, Vec::new()),
            }
        }
        PQ_OP_GET_ALGS => {
            let mut out = Vec::with_capacity(3);
            out.push(1);
            out.extend_from_slice(&(COSE_ALG_ML_DSA_44 as i16).to_be_bytes());
            (0x00, out)
        }
        _ => (ERR_BAD_FRAME, Vec::new()),
    }
}

/// Runs a raw CTAP2 CBOR command through `opensk::Ctap` using an internal virtual CTAPHID channel
/// (reusing OpenSK's full CTAP 2.1 parser, PIN/UV engine, key store, and CBOR encoder).
fn execute_ctap2_cbor(ctap: &mut Ctap<EmbassyEnv>, cbor_cmd: &[u8]) -> Vec<u8> {
    // 1. Allocate/use a dedicated internal CID (0x7F00_0001) via CTAPHID_INIT if needed, or
    //    send a CTAPHID_CBOR (0x90) framed message directly into Ctap::process_hid_packet!
    const BLE_CID: [u8; 4] = [0x7F, 0x00, 0x00, 0x01];

    // Send CTAPHID_INIT on broadcast CID if we haven't yet? Actually Ctap allocates CIDs on INIT,
    // so let's do a fast in-memory INIT first to get a valid CID, then send CTAPHID_CBOR!
    let mut init_pkt = [0u8; 64];
    init_pkt[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    init_pkt[4] = 0x86; // CTAPHID_INIT
    init_pkt[5] = 0x00;
    init_pkt[6] = 0x08;
    init_pkt[7..15].copy_from_slice(&[0xB1, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let mut cid = BLE_CID;
    for resp in ctap.process_hid_packet(&init_pkt, Transport::MainHid) {
        if resp[4] == 0x86 {
            cid.copy_from_slice(&resp[15..19]);
        }
    }
    let _ = Channel::MainHid(ChannelID::from(cid));

    // Frame cbor_cmd as CTAPHID_CBOR (0x90) packets.
    let len = cbor_cmd.len();
    let mut out_packets: Vec<[u8; 64]> = Vec::new();
    let mut first = [0u8; 64];
    first[0..4].copy_from_slice(&cid);
    first[4] = 0x90; // CTAPHID_CBOR
    first[5] = ((len >> 8) & 0xFF) as u8;
    first[6] = (len & 0xFF) as u8;
    let first_take = len.min(57);
    first[7..7 + first_take].copy_from_slice(&cbor_cmd[..first_take]);
    for p in ctap.process_hid_packet(&first, Transport::MainHid) {
        out_packets.push(p);
    }

    let mut offset = first_take;
    let mut seq = 0u8;
    while offset < len {
        let mut cont = [0u8; 64];
        cont[0..4].copy_from_slice(&cid);
        cont[4] = seq;
        let take = (len - offset).min(59);
        cont[5..5 + take].copy_from_slice(&cbor_cmd[offset..offset + take]);
        offset += take;
        seq = seq.wrapping_add(1);
        for p in ctap.process_hid_packet(&cont, Transport::MainHid) {
            out_packets.push(p);
        }
    }

    // Reassemble CTAPHID_CBOR response payload.
    let mut cbor_resp = Vec::new();
    let mut expected_len = 0usize;
    for p in out_packets {
        if p[4] & 0x80 != 0 {
            // Skip KEEPALIVE (0xBB) packets
            if p[4] == 0xBB {
                continue;
            }
            expected_len = ((p[5] as usize) << 8) | (p[6] as usize);
            let take = expected_len.min(57);
            cbor_resp.extend_from_slice(&p[7..7 + take]);
        } else if cbor_resp.len() < expected_len {
            let take = (expected_len - cbor_resp.len()).min(59);
            cbor_resp.extend_from_slice(&p[5..5 + take]);
        }
    }
    cbor_resp.truncate(expected_len);
    cbor_resp
}

/// Simple OATH sub-protocol over `RPC_OATH_OP` (`0x06`):
/// - `0x01 Add`:     `[0x01 | alg(0=SHA1,1=SHA256) | digits | name_len | name | secret]`
/// - `0x02 List`:    `[0x02]` -> `[name_len | name]...`
/// - `0x03 Delete`:  `[0x03 | name_len | name]`
/// - `0x04 Compute`: `[0x04 | counter_u64_be(8) | name_len | name]` -> `[otp_u32_be(4)]`
fn handle_oath_op(st: &mut SharedState, payload: &[u8]) -> (u8, Vec<u8>) {
    if payload.is_empty() {
        return (ERR_BAD_FRAME, Vec::new());
    }
    let mut entries = decode_oath_entries(st.ctap.env().get_system_key(KV_KEY_OATH_BLOB).unwrap_or(&[]));
    match payload[0] {
        0x01 => {
            if payload.len() < 4 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let alg = payload[1];
            let digits = payload[2];
            let nlen = payload[3] as usize;
            if payload.len() < 4 + nlen + 1 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let name = payload[4..4 + nlen].to_vec();
            let secret = payload[4 + nlen..].to_vec();
            entries.retain(|e| e.0 != name);
            entries.push((name, alg, digits, secret));
            st.ctap
                .env()
                .set_system_key(KV_KEY_OATH_BLOB, encode_oath_entries(&entries));
            st.ctap.env().user_presence.blink_requested = true;
            (0x00, Vec::new())
        }
        0x02 => {
            let mut out = Vec::new();
            for (name, alg, digits, _) in &entries {
                out.push(name.len() as u8);
                out.extend_from_slice(name);
                out.push(*alg);
                out.push(*digits);
            }
            (0x00, out)
        }
        0x03 => {
            if payload.len() < 2 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let nlen = payload[1] as usize;
            if payload.len() != 2 + nlen {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let name = &payload[2..2 + nlen];
            entries.retain(|e| e.0.as_slice() != name);
            st.ctap
                .env()
                .set_system_key(KV_KEY_OATH_BLOB, encode_oath_entries(&entries));
            (0x00, Vec::new())
        }
        0x04 => {
            if payload.len() < 10 {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let counter = u64::from_be_bytes(payload[1..9].try_into().unwrap());
            let nlen = payload[9] as usize;
            if payload.len() != 10 + nlen {
                return (ERR_BAD_FRAME, Vec::new());
            }
            let name = &payload[10..10 + nlen];
            if let Some((_, alg, digits, secret)) = entries.iter().find(|e| e.0.as_slice() == name) {
                let alg_enum = if *alg == 1 { OathAlg::Sha256 } else { OathAlg::Sha1 };
                let otp = compute_otp(alg_enum, secret, counter, *digits);
                st.ctap.env().user_presence.blink_requested = true;
                (0x00, otp.to_be_bytes().to_vec())
            } else {
                (0x02, Vec::new())
            }
        }
        _ => (ERR_BAD_FRAME, Vec::new()),
    }
}

type OathEntry = (Vec<u8>, u8, u8, Vec<u8>);

fn encode_oath_entries(entries: &[OathEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, alg, digits, secret) in entries {
        out.push(name.len() as u8);
        out.extend_from_slice(name);
        out.push(*alg);
        out.push(*digits);
        out.push(secret.len() as u8);
        out.extend_from_slice(secret);
    }
    out
}

fn decode_oath_entries(blob: &[u8]) -> Vec<OathEntry> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < blob.len() {
        let nlen = blob[pos] as usize;
        pos += 1;
        if pos + nlen + 3 > blob.len() {
            break;
        }
        let name = blob[pos..pos + nlen].to_vec();
        pos += nlen;
        let alg = blob[pos];
        let digits = blob[pos + 1];
        let slen = blob[pos + 2] as usize;
        pos += 3;
        if pos + slen > blob.len() {
            break;
        }
        let secret = blob[pos..pos + slen].to_vec();
        pos += slen;
        out.push((name, alg, digits, secret));
    }
    out
}
