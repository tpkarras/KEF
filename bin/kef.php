<?php
/*
KEF v1.5.26.4 by tpkarras (https://github.com/tpkarras/KEF)
This code is licensed under the GNU General Public License v3.0
*/

  if(version_compare(PHP_VERSION, "7.4.0") == -1){

  throw new Exception("Error loading KEF: PHP version is less than 7.4.0");

  }

require("kef/settings.php");
require("kef/tools/characters.php");
require("kef/tools/ciphers.php");
require("kef/tools/octets.php");
require("kef/cryptography.php");
require("kef/exceptions.php");
