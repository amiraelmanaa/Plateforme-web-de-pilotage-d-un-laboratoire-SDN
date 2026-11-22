
#!/usr/bin/env python3

import argparse
import time

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


class ProjetSDNTopo(Topo):

    def build(self):

        # 1. Switches
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        # 2. Hôtes : zone clients
        h3 = self.addHost('h3', ip='10.0.1.15/24')
        h8 = self.addHost('h8', ip='10.0.1.11/24')
        h9 = self.addHost('h9', ip='10.0.1.12/24')

        # Zone serveurs
        h1 = self.addHost('h1', ip='10.0.2.20/24')
        h2 = self.addHost('h2', ip='10.0.2.10/24')
        h4 = self.addHost('h4', ip='10.0.2.30/24')

        # Zone interne
        h5 = self.addHost('h5', ip='10.0.3.10/24')
        h6 = self.addHost('h6', ip='10.0.3.21/24')
        h7 = self.addHost('h7', ip='10.0.3.22/24')

        # 3. Routeur
        r1 = self.addHost('r1')

        # 4. Connexions
        for host in [h3, h8, h9]:
            self.addLink(host, s1)

        for host in [h1, h2, h4]:
            self.addLink(host, s2)

        for host in [h5, h6, h7]:
            self.addLink(host, s3)

        # 5. Routeur vers les trois switches
        self.addLink(r1, s1)
        self.addLink(r1, s2)
        self.addLink(r1, s3)


def run(open_cli=False):

    net = Mininet(
        topo=ProjetSDNTopo(),
        controller=None,
        switch=OVSSwitch,
        autoSetMacs=True,
        build=False
    )

    net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6653
    )

    try:
        info('\n*** Construction du réseau ***\n')
        net.build()
        net.start()

        # Configuration du routeur
        r1 = net.get('r1')

        r1.setIP('10.0.1.1/24', intf='r1-eth0')
        r1.setIP('10.0.2.1/24', intf='r1-eth1')
        r1.setIP('10.0.3.1/24', intf='r1-eth2')

        r1.cmd('sysctl -w net.ipv4.ip_forward=1')

        # Passerelles
        gateways = {
            'h3': '10.0.1.1',
            'h8': '10.0.1.1',
            'h9': '10.0.1.1',
            'h1': '10.0.2.1',
            'h2': '10.0.2.1',
            'h4': '10.0.2.1',
            'h5': '10.0.3.1',
            'h6': '10.0.3.1',
            'h7': '10.0.3.1'
        }

        for host, gateway in gateways.items():
            net.get(host).setDefaultRoute('via ' + gateway)

        info('\n*** Topologie prête ***\n')

        if open_cli:
            CLI(net)
        else:
            info('*** Mode API : réseau maintenu actif ***\n')
            while True:
                time.sleep(1)

    except KeyboardInterrupt:
        info('\n*** Arrêt demandé ***\n')

    finally:
        net.stop()
        info('\n*** Réseau arrêté ***\n')


if __name__ == '__main__':

    parser = argparse.ArgumentParser()
    parser.add_argument(
        '--cli',
        action='store_true',
        help='Ouvrir la CLI Mininet'
    )

    args = parser.parse_args()

    setLogLevel('info')
    run(open_cli=args.cli)

