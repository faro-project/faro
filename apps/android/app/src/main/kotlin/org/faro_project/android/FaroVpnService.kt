package org.faro_project.android

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import org.faro_project.core.BlockFilter
import org.faro_project.core.DnsFilter
import org.faro_project.core.DnsStep
import org.faro_project.core.FilterListener
import org.faro_project.core.tunnelNetwork
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Layer 1 of website blocking (docs/BLOCKING.md §10): a DNS-only VPN. The tunnel has the iPhone
 * tunnel's addresses and routes for only its own DNS address and the known encrypted-DNS resolvers, so no
 * other traffic enters it. Every packet goes through the Rust `DnsFilter` (`faro-dnsfilter`'s `Session`);
 * a blocked name is answered in the tunnel, an allowed one is sent to the network's own resolver over a
 * [protect]ed socket, and the answer is checked on its way back. No name, address or packet is logged.
 *
 * Faro asks for **Always-on VPN** at setup, so Android restarts this service after a reboot. If the
 * member revokes the VPN, or another VPN takes over, [onRevoke] raises `FilterOff` and the allies are told.
 */
class FaroVpnService : VpnService() {
    private val running = AtomicBoolean(false)
    private val pool: ExecutorService = Executors.newCachedThreadPool { r -> Thread(r, "faro-dns").apply { isDaemon = true } }
    private val writeLock = Any()
    private var tun: ParcelFileDescriptor? = null
    private var filter: DnsFilter? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var reporter: java.util.concurrent.ScheduledExecutorService? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Needs the member's one-time consent (VpnService.prepare); without it there is nothing to run.
        if (prepare(this) == null) startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        if (!running.compareAndSet(false, true)) return
        pool.execute {
            try {
                val core = FaroCore.get(this)
                val dns = DnsFilter(PackagedAssets.domainsManifestPath(this))
                filter = dns
                // The list in force now, and every change of it, until the tunnel stops. A tightening
                // is in it at once; a loosening only when its delay is over.
                // Layer 2 hears what this filter blocks, and whether it runs (BLOCKING.md §11).
                core.attachDns(dns)
                dns.setFilter(core.blockFilter())
                core.setFilterListener(object : FilterListener {
                    override fun filterChanged(filter: BlockFilter) = dns.setFilter(filter)
                })
                val net = tunnelNetwork()
                val builder = Builder()
                    .setSession(getString(R.string.app_name))
                    .setMtu(net.mtu.toInt())
                    .setBlocking(true)
                    .addAddress(net.ipv4Address, 32)
                    .addAddress(net.ipv6Address, 128)
                    .addDnsServer(net.ipv4Dns)
                    .addDnsServer(net.ipv6Dns)
                net.ipv4Routes.forEach { builder.addRoute(it, 32) }
                net.ipv6Routes.forEach { builder.addRoute(it, 128) }
                val fd = builder.establish() ?: run {
                    running.set(false)
                    return@execute
                }
                tun = fd
                VpnWatch.tunnelUp(this, true)
                VpnWatch.alwaysOn(this, isAlwaysOn)
                watchNetworks(dns)
                startReporting(core, dns)
                readLoop(fd, dns)
            } catch (e: Exception) {
                // Only the kind of failure: a message could carry an address.
                Log.w(TAG, "the tunnel stopped: ${e.javaClass.simpleName}")
            } finally {
                stopTunnel()
            }
        }
    }

    /** Packets from the phone's resolver, one at a time, until the tunnel closes. */
    private fun readLoop(fd: ParcelFileDescriptor, dns: DnsFilter) {
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(MAX_PACKET)
        val power = getSystemService(PowerManager::class.java)
        while (running.get()) {
            val n = try {
                input.read(buffer)
            } catch (_: IOException) {
                return
            }
            if (n <= 0) continue
            val packet = buffer.copyOf(n)
            act(dns.handlePacket(packet, System.currentTimeMillis(), power.isInteractive), output, dns)
        }
    }

    /** Does what the filter says: write packets back, or send a query to the network's resolver. */
    private fun act(step: DnsStep, out: FileOutputStream, dns: DnsFilter) {
        when (step) {
            is DnsStep.Reply -> synchronized(writeLock) {
                try {
                    step.packets.forEach { out.write(it) }
                } catch (_: IOException) {
                    // The tunnel is closing.
                }
            }
            is DnsStep.Send -> pool.execute { forwardUdp(step.server, step.payload, out, dns) }
            is DnsStep.SendTcp -> pool.execute { forwardTcp(step.server, step.id, step.payload, out, dns) }
            DnsStep.Nothing -> Unit
        }
    }

    private fun forwardUdp(server: String, payload: ByteArray, out: FileOutputStream, dns: DnsFilter) {
        val id = queryId(payload)
        val power = getSystemService(PowerManager::class.java)
        try {
            DatagramSocket().use { socket ->
                // Its own traffic must not enter the tunnel again.
                if (!protect(socket)) throw IOException("protect")
                socket.soTimeout = UPSTREAM_TIMEOUT_MS
                val (host, port) = splitServer(server)
                socket.connect(InetSocketAddress(InetAddress.getByName(host), port))
                socket.send(DatagramPacket(payload, payload.size))
                val reply = ByteArray(MAX_PACKET)
                val packet = DatagramPacket(reply, reply.size)
                socket.receive(packet)
                act(dns.handleAnswer(server, reply.copyOf(packet.length), false, System.currentTimeMillis(), power.isInteractive), out, dns)
            }
        } catch (_: Exception) {
            if (running.get()) act(dns.upstreamFailed(id, System.currentTimeMillis()), out, dns)
        }
    }

    private fun forwardTcp(server: String, id: UShort, payload: ByteArray, out: FileOutputStream, dns: DnsFilter) {
        val power = getSystemService(PowerManager::class.java)
        try {
            Socket().use { socket ->
                if (!protect(socket)) throw IOException("protect")
                socket.soTimeout = UPSTREAM_TIMEOUT_MS
                val (host, port) = splitServer(server)
                socket.connect(InetSocketAddress(InetAddress.getByName(host), port), UPSTREAM_TIMEOUT_MS)
                val o = socket.getOutputStream()
                o.write(byteArrayOf((payload.size shr 8).toByte(), payload.size.toByte()))
                o.write(payload)
                o.flush()
                val i = socket.getInputStream()
                val head = ByteArray(2)
                readFully(i, head)
                val length = ((head[0].toInt() and 0xff) shl 8) or (head[1].toInt() and 0xff)
                if (length <= 0 || length > MAX_PACKET) throw IOException("length")
                val answer = ByteArray(length)
                readFully(i, answer)
                act(dns.handleAnswer(server, answer, true, System.currentTimeMillis(), power.isInteractive), out, dns)
            }
        } catch (_: Exception) {
            if (running.get()) act(dns.upstreamFailed(id, System.currentTimeMillis()), out, dns)
        }
    }

    /** The network's own resolvers, kept up to date as the phone moves between networks. */
    private fun watchNetworks(dns: DnsFilter) {
        val cm = getSystemService(ConnectivityManager::class.java)
        fun refresh() {
            val servers = ArrayList<String>()
            for (n in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                // Not this tunnel, and a network that reaches the internet.
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                cm.getLinkProperties(n)?.dnsServers?.forEach { servers.add(it.hostAddress ?: return@forEach) }
            }
            dns.setUpstreams(servers.distinct())
        }
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = refresh()
            override fun onLost(network: Network) = refresh()
            override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) = refresh()
        }
        callback = cb
        cm.registerNetworkCallback(
            android.net.NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),
            cb,
        )
        refresh()
    }

    /** Hands blocked-lookup summaries and bursts to the core about once a minute. */
    private fun startReporting(core: org.faro_project.core.FaroAndroid, dns: DnsFilter) {
        val r = Executors.newSingleThreadScheduledExecutor { x -> Thread(x, "faro-dns-report").apply { isDaemon = true } }
        reporter = r
        r.scheduleWithFixedDelay({
            try {
                // Android says whether it restarts this VPN by itself only to the service itself.
                VpnWatch.alwaysOn(this, isAlwaysOn)
                core.reportDns(dns, System.currentTimeMillis())
            } catch (e: Exception) {
                Log.w(TAG, "could not report blocked lookups: ${e.javaClass.simpleName}")
            }
        }, REPORT_SECONDS, REPORT_SECONDS, TimeUnit.SECONDS)
    }

    /** The member turned the VPN off, or another VPN took over: the allies are told (BLOCKING.md §10). */
    override fun onRevoke() {
        VpnWatch.revoked(this)
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        pool.shutdownNow()
        super.onDestroy()
    }

    private fun stopTunnel() {
        running.set(false)
        VpnWatch.tunnelUp(this, false)
        reporter?.shutdownNow()
        reporter = null
        callback?.let {
            try {
                getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
            } catch (_: IllegalArgumentException) {
            }
        }
        callback = null
        try {
            FaroCore.get(this).setFilterListener(null)
        } catch (_: Exception) {
        }
        try {
            tun?.close()
        } catch (_: IOException) {
        }
        tun = null
        filter?.stopped()
        filter = null
    }

    companion object {
        private const val TAG = "FaroVpn"
        private const val MAX_PACKET = 65_535
        private const val UPSTREAM_TIMEOUT_MS = 5_000
        private const val REPORT_SECONDS = 60L

        /** Starts the tunnel if the member has agreed to the VPN (see [VpnService.prepare]). */
        fun start(context: Context) {
            try {
                context.startService(Intent(context, FaroVpnService::class.java))
            } catch (e: Exception) {
                Log.w(TAG, "could not start the tunnel: ${e.javaClass.simpleName}")
            }
        }

        private fun queryId(payload: ByteArray): UShort =
            if (payload.size >= 2) (((payload[0].toInt() and 0xff) shl 8) or (payload[1].toInt() and 0xff)).toUShort() else 0u

        /** `host:port`, or `[v6%scope]:port`, as the core names a resolver. */
        private fun splitServer(server: String): Pair<String, Int> {
            val i = server.lastIndexOf(':')
            val host = server.substring(0, i).removePrefix("[").removeSuffix("]")
            return host to server.substring(i + 1).toInt()
        }

        private fun readFully(i: java.io.InputStream, b: ByteArray) {
            var off = 0
            while (off < b.size) {
                val n = i.read(b, off, b.size - off)
                if (n < 0) throw IOException("closed")
                off += n
            }
        }
    }
}
