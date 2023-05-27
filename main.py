from OpenSSL import crypto
import argparse 
import os


#Directories we need to store pki informations
PKI = "./PKI"
private = os.path.abspath(os.path.dirname(__file__)) + "/PKI/private"
certs = os.path.abspath(os.path.dirname(__file__)) + "/PKI/certs"


#Create a private/public keypair
def createKeyPair(type, bits):
    pkey = crypto.PKey()
    pkey.generate_key(type, bits)
    return pkey 


#Generate a certificate Signing Request (CSR)
def createCertRequest(pkey, certName):  
    req = crypto.X509Req()
    req.get_subject()
    req.get_subject().CN = certName
    req.set_pubkey(pkey)
    req.sign(pkey, 'sha256')
    return req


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


def loadCaFile():
    with open(certs + '/ca.crt', 'r') as ca_file:
        ca = crypto.load_certificate(crypto.FILETYPE_PEM, ca_file.read().encode("utf-8"))

    return ca


#Create certificates signed by the ca and store it in files
def createCert(certName):
    #Create the CSR
    certKey = createKeyPair(crypto.TYPE_RSA, 2048)
    req = createCertRequest(certKey, certName)

    #Load ca Filermations :
    try :
        caCert = loadCaFile()
    except FileNotFoundError:
        print("Certificate authority doesn't exist! \n")
        exit()
    
    with open(private + '/ca.key', 'r') as caKeyFile:
            caKey = crypto.load_privatekey(crypto.FILETYPE_PEM, caKeyFile.read())

    
    #Create a serial number file
    try:
        with open(PKI + '/serial', 'r') as serialFile :
            serial = int(serialFile.readline())
    except FileNotFoundError:
        serial = 1


    #Sign the CSR
    cert = crypto.X509()
    cert.set_subject(req.get_subject())
    cert.set_issuer(caCert.get_subject()) 
    cert.set_pubkey(req.get_pubkey())
    cert.set_serial_number(serial)
    cert.gmtime_adj_notBefore(0)
    cert.gmtime_adj_notAfter(365 * 24*60*60)
    cert.sign(caKey, 'sha256')


    #Store cert to files
    with open(private + '/' + certName + '.key', 'w') as keyFile:
        keyFile.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, certKey).decode("utf-8"))

    with open(certs + '/' + certName + '.crt', 'w') as certFile:
        certFile.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert).decode("utf-8"))


    print("\nCert named <" + certName + "> successfully created and stored at PKI directory \n")

    #Update serial number
    with open(PKI + '/serial', 'w') as serialFile:
        serialFile.write(str(serial + 1))

    #Create an index.txt file
    with open(PKI + '/index.txt', 'a') as db:
        index = 'Valid\t' + str(cert.get_serial_number()) + '\t\t' + certName + '\t\t' + str(cert.get_issuer().CN) + '\n'
        db.write(index)



def loadcertFile(certName):
    with open(certs + '/' + certName + '.crt', 'r') as certFile:
        cert = crypto.load_certificate(crypto.FILETYPE_PEM, certFile.read())
    return cert



#Create a pfx file from a given certificate and store it in files
def create_pkcs12(certName):
    #Load ca certificate
    try:
        caCert = loadCaFile()
    except FileNotFoundError:
        print("Certificate authority doesn't exist! \n")
        exit()
   
    #Load certificate informations
    try:
        cert = loadcertFile(certName)
    except FileNotFoundError:
        print("Certificate <" +certName+ "> doesn't exist! \n")
        exit()
    
    with open(private + '/' + certName + '.key', 'r') as keyFile:
        key = crypto.load_privatekey(crypto.FILETYPE_PEM, keyFile.read())

    #create a pkcs12 object
    pkcs12 = crypto.PKCS12()
    pkcs12.set_ca_certificates([caCert])
    pkcs12.set_certificate(cert)
    pkcs12.set_privatekey(key)

    #store pfx to files
    with open(certs + '/' + certName + '.pfx', 'wb') as pfxFile :
        pfxFile.write(pkcs12.export())
        print("\nPKCS12 file successfully generated and stored at PKI directory \n")



#Define arguments required !
def getArguments():
    parser = argparse.ArgumentParser()
    arg_group = parser.add_mutually_exclusive_group()
    parser.add_argument('--ca', help='Create a self signed certificate', action='store_true')
    parser.add_argument('--student', help='Create a certificate signed by the ca', action='store_true')
    parser.add_argument('--pfx', help='Create a pfx file', action='store_true')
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

    elif args.student:
        if args.cn is None:
            parser.error("[--student] requires a certificate name, specify it with the command <--cn> \n")

        createCert(args.cn)

    elif args.pfx:
        if args.cn is None:
            parser.error("[--pfx] requires a certificate name, specify it with the command <--cn> \n")

        create_pkcs12(args.cn)

    else:
        parser.error("Argument requiered! \n")



    

        
