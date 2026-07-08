# Create the database with POSTGREE

## Step 1: Install POSTGREE
```
sudo apt update
sudo -u postgres psql
```
## Step 2: Create a user
Import repository key
```
sudo apt install curl ca-certificates
sudo install -d /usr/share/postgresql-common/pgdg
sudo curl -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc --fail https://www.postgresql.org/media/keys/ACCC4CF8.asc
```

## Step 3: Create pgdg.sources

Use the next command line:
```
sudo nano /etc/apt/sources.list.d/pgdg.sources
```

And put this information, but change resolute by noble (Ubuntu 24.04)
```
Types: deb deb-src
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: resolute-pgdg
Architectures: amd64
Components: main
Signed-By: /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
```
## Step 4: Update version PostgreSQL 18
```
sudo apt update
sudo apt install postgresql-18
```
Now we are going to install pgadmin
## Step 5: Install pgAdmin
```
#
# Setup the repository
#

# Install the public key for the repository (if not done previously):
curl -fsS https://www.pgadmin.org/static/packages_pgadmin_org.pub | sudo gpg --dearmor -o /etc/apt/keyrings/packages-pgadmin-org.gpg
sudo apt remove --purge pgadmin4 pgadmin4-desktop

# Create the repository configuration file:
sudo sh -c 'echo "deb [signed-by=/etc/apt/keyrings/packages-pgadmin-org.gpg] https://ftp.postgresql.org/pub/pgadmin/pgadmin4/apt/$(lsb_release -cs) pgadmin4 main" > /etc/apt/sources.list.d/pgadmin4.list && apt update'

#
# Install pgAdmin
#

# Install for both desktop and web modes:
sudo apt install pgadmin4

# Install for desktop mode only:
sudo apt install pgadmin4-desktop

# Install for web mode only: 
sudo apt install pgadmin4-web 

# Configure the webserver, if you installed pgadmin4-web:
sudo /usr/pgadmin4/bin/setup-web.sh
```

## Step 6: Get into http://localhost/pgadmin4/
Insert your name and password
Object -> register -> server

## Step 7: Configure your username in postgree
```
sudo -u postgres psql
```
```
alter user postgres with password 'pwd';
```
## Step 8: 