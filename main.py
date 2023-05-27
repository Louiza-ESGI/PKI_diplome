from OpenSSL import crypto
import argparse 
import os
from datetime import datetime
from shutil import copy


#Directories we need to store pki informations
PKI = "./PKI"
private = os.path.abspath(os.path.dirname(__file__)) + "/PKI/private"
certs = os.path.abspath(os.path.dirname(__file__)) + "/PKI/certs"


#Create a private/public keypair
def createKeyPair(type, bits):
    pkey = crypto.PKey()
    pkey.generate_key(type, bits)
    return pkey 


#Create a self signed certificate and store it in files
def createCa():
    pkey = createKeyPair(crypto.TYPE_RSA, 2048)

    #Create PKI directory to store all the data
    if not os.path.exists(PKI) :
        os.mkdir(PKI)

    if os.path.exists('PKI/certs') :
        print("Error: ca certificate already exists!")
        exit()
    else:
        os.mkdir('PKI/certs')

    if os.path.exists('PKI/private') :
        print("Error: ca private key already exists!")
        exit()
    else:
        os.mkdir('PKI/private')
    
    #create an x509 certificate
    ca = crypto.X509()
    ca.get_subject().C = 'FR'
    ca.get_subject().ST = 'ILE DE FRANCE'
    ca.get_subject().L = 'PARIS'
    ca.get_subject().O = 'Ministere de l Education Nationale'
    ca.get_subject().OU = 'Service de remise des diplomes'
    ca.get_subject().CN = 'Paris8'
    ca.set_serial_number(1)
    ca.gmtime_adj_notBefore(0)
    ca.gmtime_adj_notAfter(365 * 24*60*60)
    ca.set_issuer(ca.get_subject())
    ca.set_pubkey(pkey)
    ca.sign(pkey, 'sha256')
        
    #Store ca Filermations
    with open(private + '/ca.key', 'w') as ca_pkey_file :
        ca_pkey_file.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, pkey).decode("utf-8"))

    with open(certs + '/ca.crt', 'w') as caCert_file:
        caCert_file.write(crypto.dump_certificate(crypto.FILETYPE_PEM, ca).decode("utf-8"))

    print("\nSelf signed certificate successfully created and stored at PKI directory \n")


#Define arguments required !
def getArguments():
    parser = argparse.ArgumentParser()
    arg_group = parser.add_mutually_exclusive_group()
    parser.add_argument('--ca', help='Create a self signed certificate', action='store_true')
    parser.add_argument('--cn', help='certificate name')

    return parser.parse_args()



if __name__ == '__main__':
    args = getArguments()
    parser = argparse.ArgumentParser()
    
    #Check command line arguments
    if args.ca:
        if args.cn:
            parser.error("[--ca] doesn't require a certificate name \n")

        createCa()

    else:
        parser.error("Argument requiered! \n")



    

        