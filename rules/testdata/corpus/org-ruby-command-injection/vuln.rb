def ping(params)
  `ping -c 1 #{params[:host]}`
end
