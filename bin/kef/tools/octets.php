<?php
namespace tpkarras\KEF\Tools;

function encodeOctet(int $contents){

	if($contents < 0){
		
	throw new \tpkarras\KEF\Exceptions\InvalidValueError("Contents cannot be less than 0");
	
	}

$octet = "";

while(true){

	if($contents > 128){
	
	$octet .= hex2bin(dechex(255));
	$contents = $contents - 128;

	} else {

	$contents = dechex($contents);

		if(strlen($contents) & 1){
	
		$contents = "0".$contents;

		}
	
	$octet .= hex2bin($contents);
	
	break;
	
	}

}

return $octet;

}